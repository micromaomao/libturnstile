use std::{
	borrow::Cow,
	ffi::OsStr,
	io::{self, Write},
	os::fd::{AsRawFd, BorrowedFd},
	os::unix::{ffi::OsStrExt, process::CommandExt},
	path::Path,
	process::{Command, Stdio},
};

use libturnstile::{
	CheckCoveredResult, ManagedMountPoint, ManagedPlaceholder, ManagedTreeEntry, MountAttributes,
	access::AccessRequest,
};
use log::debug;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Debug, Clone)]
pub struct PrompterRequest<'a> {
	/// Randomly generated ID for this instance of the turnstile-sandbox.
	/// This will be the same value for all requests coming from this
	/// sandbox.
	pub sandbox_id: u64,
	/// The command (program and arguments) being run inside the sandbox.
	pub sandbox_cmd: Vec<String>,
	/// The PID of the process that caused this access request.
	pub request_pid: u32,
	/// The /proc/.../comm of the process that caused this access request
	/// (with space trimmed).
	pub request_comm: String,
	/// The access request data.
	///
	/// Unlike [`rwx_permissions`](Self::rwx_permissions), the paths here
	/// are taken from the in-sandbox view of the request and may not be
	/// fully resolved: if the path cannot be resolved inside the sandbox
	/// (e.g. because a symlink along it has not been mirrored yet), the
	/// serialized target falls back to the raw path the process passed
	/// (with `valid: false`).  Prefer `rwx_permissions` for deciding what
	/// to mount.
	pub access_request: &'a AccessRequest,
	/// An opened fd number (passed to the prompter) for the /proc/<pid>
	/// directory of the requesting process, or null if opening this fd
	/// failed.
	pub pidfd: Option<u32>,
	/// For filesystem operations, this is the request represented in a
	/// "r/w/x <file>" format.  Symlinks are identified and their target
	/// chased, where applicable.
	pub rwx_permissions: Vec<ResolvedPermission<'a>>,
	/// Path to the config file
	pub config_path: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct ResolvedPermission<'a> {
	/// The resolved target, or its parent for operations changing a
	/// directory's content (in which case child_name is set)
	target: Target<'a>,
	child_name: Option<&'a Path>,
	read: bool,
	write: bool,
	exec: bool,
	/// Unwalked path suffix, or `None` for a non-opaque target.
	opaque_suffix: Option<Cow<'a, str>>,
	target_covered: bool,
	grant_attrs: MountAttributes,
	covering_mount: Option<&'a Path>,
	missing_symlinks: Vec<MissingSymlink<'a>>,
}

#[derive(Serialize, Debug, Clone)]
struct Target<'a> {
	path: &'a Path,
	host_path: Option<&'a Path>,
}

#[derive(Serialize, Debug, Clone)]
struct MissingSymlink<'a> {
	path: &'a Path,
	target: &'a Path,
}

impl<'a> From<&'a CheckCoveredResult> for ResolvedPermission<'a> {
	fn from(c: &'a CheckCoveredResult) -> Self {
		Self {
			target: Target {
				path: Path::new(&c.sandbox_path),
				host_path: c.host_source.as_ref().map(|s| Path::new(&s.path)),
			},
			child_name: c.child_name.as_deref().map(Path::new),
			read: c.need_read,
			write: c.need_write,
			exec: c.need_exec,
			opaque_suffix: c.opaque_suffix.as_deref().map(OsStr::to_string_lossy),
			target_covered: c.target_covered(),
			grant_attrs: c.grant_attrs(),
			covering_mount: c.matching_entry.as_ref().and_then(|m| {
				matches!(m.entry, ManagedTreeEntry::BindMount(_)).then(|| Path::new(&m.path))
			}),
			missing_symlinks: c
				.missing_symlinks()
				.map(|hop| MissingSymlink {
					path: Path::new(&hop.sandbox_path),
					target: Path::new(OsStr::from_bytes(hop.symlink.target.as_bytes())),
				})
				.collect(),
		}
	}
}

#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "snake_case")]
pub enum Action {
	Continue(#[serde(deserialize_with = "deserialize_true")] bool),
	/// The positive errno
	SendError(i32),
}

/// Deserialize a `bool` that is required to be `true`, used so that e.g.
/// `{"continue": true}` is accepted but `{"continue": false}` is
/// rejected.
fn deserialize_true<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
	D: serde::Deserializer<'de>,
{
	let value = bool::deserialize(deserializer)?;
	if !value {
		return Err(serde::de::Error::custom("must be true"));
	}
	Ok(value)
}

// Prompters may still echo a trailing "/." from access_request. Other
// dot components cannot be passed to FsTree without resolving them first.
fn deserialize_sandbox_path<'de, D: serde::Deserializer<'de>>(
	deserializer: D,
) -> Result<String, D::Error> {
	let mut path = String::deserialize(deserializer)?;
	if path.ends_with("/.") {
		path.truncate((path.len() - 2).max(1));
	}
	if !path.starts_with('/')
		|| path.contains('\0')
		|| (path != "/" && path[1..].split('/').any(|s| matches!(s, "" | "." | "..")))
	{
		return Err(serde::de::Error::custom(
			"expected a canonical absolute sandbox path",
		));
	}
	Ok(path)
}

#[derive(Deserialize, Debug, Clone)]
pub struct MountsToAdd {
	/// The path to mount on.
	#[serde(deserialize_with = "deserialize_sandbox_path")]
	pub mount_point: String,
	#[serde(flatten)]
	pub mount: ManagedMountPoint,
}

#[derive(Deserialize, Debug, Clone)]
pub struct PlaceholderToAdd {
	/// The path to create the placeholder at.
	#[serde(deserialize_with = "deserialize_sandbox_path")]
	pub path: String,
	/// If set, turnstile-sandbox stats the host path at `path` (no
	/// symlink following) and mirrors its type/metadata as the
	/// placeholder.  See `build_resolve_placeholder`.  Mutually exclusive
	/// with any `placeholder` fields.
	#[serde(default)]
	pub match_host: bool,
	#[serde(flatten)]
	pub placeholder: Option<ManagedPlaceholder>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct PrompterResponse {
	/// What to do with this syscall, after applying the changes requested
	/// by the prompter in the following fields.
	pub action: Action,
	/// Signal that the config has been modified by the prompter and
	/// should be reloaded and changes applied before continuing.
	#[serde(default)]
	pub reload_config: bool,
	/// Mounts to add to this sandbox.  This does not persist it to the
	/// config, and changes made this way will be reverted when the config
	/// is reloaded.
	#[serde(default)]
	pub add_mounts: Vec<MountsToAdd>,
	/// Placeholders to add to this sandbox.  This does not persist it to
	/// the config, and changes made this way will be reverted when the
	/// config is reloaded.
	#[serde(default)]
	pub add_placeholders: Vec<PlaceholderToAdd>,
	/// If set, turnstile-sandbox will automatically create placeholders
	/// for missing symlinks across all operands. It is also possible for the
	/// prompter to manually implement this by adding placeholders.
	#[serde(default)]
	pub auto_add_symlinks: bool,
	/// If set, after applying the added mounts turnstile-sandbox widens
	/// every existing descendant mount so it is at least as permissive as
	/// the newly granted access (see `inherit_attrs_to_descendants`).
	/// For example, granting rwx on a parent will lift a more restrictive
	/// ro child mount to rwx as well.  Does not persist to the config.
	#[serde(default)]
	pub auto_widen_descendant_permissions: bool,
}

/// Launch the prompter `program`, send it `request` as a single JSON
/// object on stdin, and parse the JSON object it writes to stdout as a
/// [`PrompterResponse`].
///
/// When `pass_fd` is `Some`, the file descriptor is made inheritable
/// (its `CLOEXEC` flag is cleared in the forked child before exec) so
/// that the prompter can use it.  Its raw fd number is what the caller
/// should have placed in [`PrompterRequest::pidfd`].
///
/// All traffic to and from the prompter is logged at `debug` level.
pub fn run_prompter(
	program: &str,
	request: &PrompterRequest,
	pass_fd: Option<BorrowedFd>,
) -> io::Result<PrompterResponse> {
	let request_json = serde_json::to_string(request)
		.map_err(|e| io::Error::other(format!("serializing prompter request: {e}")))?;
	debug!("prompter <- request to {:?}: {}", program, request_json);

	let mut cmd = Command::new(program);
	cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
	if let Some(fd) = pass_fd {
		let raw = fd.as_raw_fd();
		// Clear CLOEXEC in the child so the descriptor survives exec and
		// the prompter can open paths relative to it.
		unsafe {
			cmd.pre_exec(move || {
				let flags = libc::fcntl(raw, libc::F_GETFD);
				if flags < 0 {
					return Err(io::Error::last_os_error());
				}
				if libc::fcntl(raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
					return Err(io::Error::last_os_error());
				}
				Ok(())
			});
		}
	}

	let mut child = cmd.spawn()?;
	{
		// Take and drop stdin after writing so the prompter sees EOF.
		let mut stdin = child.stdin.take().expect("stdin was piped");
		stdin.write_all(request_json.as_bytes())?;
		stdin.write_all(b"\n")?;
	}
	let output = child.wait_with_output()?;
	if !output.status.success() {
		return Err(io::Error::other(format!(
			"prompter {program:?} exited with {}",
			output.status
		)));
	}
	let stdout = String::from_utf8_lossy(&output.stdout);
	debug!("prompter -> response from {:?}: {}", program, stdout.trim());
	let response: PrompterResponse = serde_json::from_str(stdout.trim())
		.map_err(|e| io::Error::other(format!("parsing prompter response: {e}")))?;
	debug!("prompter -> parsed response: {:?}", response);
	Ok(response)
}
