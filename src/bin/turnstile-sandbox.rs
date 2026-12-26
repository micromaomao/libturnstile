use std::{
	ffi::{CStr, CString, OsStr, OsString},
	io::{self, Write},
	os::{
		fd::BorrowedFd,
		unix::{ffi::OsStrExt, process::CommandExt},
	},
	path::{Path, PathBuf},
	process::Command,
	sync::{Mutex, OnceLock, atomic::AtomicBool},
	thread::{self, sleep},
	time::Duration,
};

use clap::Parser;
use inotify::{EventMask, Inotify, WatchMask};
use libturnstile::{
	AccessRequestError, BindMountSandboxError, CheckCoveredResult, ManagedBindMountSandbox,
	ManagedPlaceholder, ManagedTreeEntry, RequestContext, SandboxOptions, TracerOptions,
	TurnstileTracer,
	access::{AccessRequest, Operation, fs::FsOperation},
	fstree::FsTree,
};
use log::{debug, error, info};

use crate::common::ProcPidFd;
use crate::config::Config;
use crate::prompter::{Action, PrompterRequest, PrompterResponse, run_prompter};

mod common;
mod config;
mod prompter;

/// A simple interactive sandbox using libturnstile
#[derive(Parser)]
#[command(name = "turnstile-sandbox")]
#[command(trailing_var_arg = true)]
struct Cli {
	/// Print shell integration code for the shell named by $SHELL and exit.
	#[arg(long = "print-shell-hook")]
	print_shell_hook: bool,

	/// Block the sandboxed process from creating more unprivileged user
	/// namespaces.
	#[arg(long = "block-nested-userns")]
	block_nested_userns: bool,

	/// Configuration for this sandbox. Changes to this file will be
	/// live-reloaded.
	#[arg(required_unless_present = "print_shell_hook")]
	config: Option<PathBuf>,

	/// If set, and if the config file provided either does not exist or is
	/// empty, a default config will be written to the file.
	#[arg(long = "default-config")]
	default_config: bool,

	/// If set, the sandbox will log denials in the form of a policy yaml,
	/// but always allow the operation to continue.  This is mutually
	/// exclusive with `--prompter` and `--qt-prompter`.
	#[arg(long = "permissive")]
	permissive: bool,

	/// If set, on access denials the sandbox will launch the given
	/// program and wait for it to make a decision.  The program is
	/// expected to accept as input a JSON object, and output a JSON
	/// object.  See src/bin/prompter.rs for the object's specification,
	/// and an example implementation at `prompter/main.py`.  This is
	/// mutually exclusive with `--permissive` and `--qt-prompter`.
	#[arg(long = "prompter")]
	prompter: Option<String>,

	/// If set, on access denials the sandbox will launch a built-in, Python and
	/// Qt-based prompter.  Mutually exclusive with `--permissive` and
	/// `--prompter`.  Requires host Python to have pyside6 and pyyaml.
	#[arg(long = "qt-prompter")]
	qt_prompter: bool,

	/// ID identifying this sandbox instance in requests sent to the prompter.
	/// Defaults to a randomly generated value.
	#[arg(long = "sandbox-id")]
	sandbox_id: Option<u64>,

	/// Program to run and its arguments
	#[arg(required_unless_present = "print_shell_hook")]
	command: Vec<OsString>,
}

const QT_PROMPTER_SCRIPT: &[u8] = include_bytes!("../../prompter/main.py");
const DEFAULT_CONFIG: &[u8] = include_bytes!("sandbox-config-default.yaml");
const FISH_HOOK: &str = include_str!("hook.fish");

fn write_default_config_if_empty(path: &Path) -> io::Result<()> {
	// Don't require write permission if the config exists.  Therefore we only
	// open if len is 0 or not exist.
	let len = match std::fs::metadata(path) {
		Ok(meta) => meta.len(),
		Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
		Err(e) => return Err(e),
	};
	if len > 0 {
		return Ok(());
	}
	let mut file = std::fs::OpenOptions::new()
		.create(true)
		.write(true)
		.truncate(false)
		.open(path)?;
	// Check again for good measure (this is still not race-free)
	if file.metadata()?.len() == 0 {
		file.write_all(DEFAULT_CONFIG)?;
	}
	Ok(())
}

#[derive(Debug, Default)]
struct DenialLogNode {
	need_read: bool,
	need_write: bool,
	need_exec: bool,
}

#[derive(Debug)]
struct Context {
	/// The sandbox used for running the target command.
	sandbox: ManagedBindMountSandbox,
	tracer: TurnstileTracer,
	pidfd: OnceLock<ProcPidFd>,
	should_exit: AtomicBool,
	permissive: bool,
	prompter: Option<String>,
	config_path: PathBuf,
	/// Expanded sandbox paths marked `ignore: true` in the config.  Any
	/// request whose resolved path equals or sits under one of these is
	/// passed through unmediated (no mount, prompt, or denial).  Replaced
	/// on every config (re)load.
	ignore_paths: Mutex<Vec<Vec<u8>>>,
	/// The command (program and arguments) being run inside the sandbox,
	/// forwarded to the prompter for display.
	sandbox_cmd: Vec<String>,
	/// Randomly generated ID identifying this sandbox instance, forwarded
	/// to the prompter so it can group requests coming from the same
	/// sandbox.
	sandbox_id: u64,
}

/// Generate a random `u64` to identify this sandbox instance using
/// `getrandom()`.
fn random_sandbox_id() -> u64 {
	let mut buf = [0u8; 8];
	let ret = unsafe { libc::getrandom(buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
	if ret != buf.len() as isize {
		panic!("getrandom failed: {}", io::Error::last_os_error());
	}
	u64::from_ne_bytes(buf)
}

struct ConfigWatcher {
	inotify: Inotify,
	file_name: OsString,
}

fn watch_config_file(path: &Path) -> io::Result<ConfigWatcher> {
	let parent = path
		.parent()
		.filter(|parent| !parent.as_os_str().is_empty())
		.unwrap_or_else(|| Path::new("."));
	let file_name = path
		.file_name()
		.ok_or_else(|| io::Error::from_raw_os_error(libc::EISDIR))?
		.to_owned();
	let inotify = Inotify::init()?;
	inotify
		.watches()
		.add(parent, WatchMask::CLOSE_WRITE | WatchMask::MOVED_TO)?;
	Ok(ConfigWatcher { inotify, file_name })
}

fn config_reload_thread(context: &'static Context, mut watcher: ConfigWatcher) {
	let mut buf = [0u8; 4096];
	while !context
		.should_exit
		.load(std::sync::atomic::Ordering::Relaxed)
	{
		let events = match watcher.inotify.read_events(&mut buf) {
			Ok(events) => events,
			Err(err) => {
				match err.kind() {
					io::ErrorKind::WouldBlock => sleep(Duration::from_millis(50)),
					io::ErrorKind::Interrupted => continue,
					_ => {
						error!(
							"error watching config file {:?}: {}",
							context.config_path, err
						);
						break;
					}
				}
				continue;
			}
		};
		let mut should_reload = false;
		for event in events {
			if event
				.mask
				.intersects(EventMask::CLOSE_WRITE | EventMask::MOVED_TO)
			{
				let name = event.name.expect(
					"CLOSE_WRITE and MOVED_TO are both only triggered for contents of the watched dir",
				);
				if name == &watcher.file_name {
					should_reload = true;
					break;
				}
			}
			if event.mask.contains(EventMask::Q_OVERFLOW) {
				should_reload = true;
				break;
			}
		}
		if should_reload {
			info!("reloading config {:?} due to changes", context.config_path);
			if let Err(e) = load_config_into_sandbox(context) {
				error!(
					"error reloading config from {:?}: {}",
					context.config_path, e
				);
			}
		}
	}
}

/// Whether `abspath` is equal to, or nested under, one of the
/// `ignore_paths` (each an absolute, expanded byte path with no trailing
/// slash).  Used to pass `ignore: true` requests through unmediated.
fn path_is_ignored(ignore_paths: &[Vec<u8>], abspath: &[u8]) -> bool {
	ignore_paths.iter().any(|prefix| {
		if prefix.as_slice() == b"/" {
			// Ignoring "/" ignores the whole tree.
			return true;
		}
		abspath == prefix.as_slice()
			|| (abspath.len() > prefix.len()
				&& abspath.starts_with(prefix)
				&& abspath[prefix.len()] == b'/')
	})
}

/// Create a redirect target on the host if it does not yet exist.
///
/// A "redirect" is a rule whose mount source (`host_path`) differs from
/// its sandbox path (e.g. mapping `/dev/shm` to `/tmp/anki-shm`).  If the
/// host source does not exist the bind mount would fail, so create it
/// here, before the mounts are built.  The new entry mirrors the sandbox
/// path's type on the host (a regular file when the sandbox path is a
/// regular file, otherwise a directory), defaulting to a directory.
fn create_missing_redirect_target(sandbox_path: &OsStr, host_path: &CStr) -> io::Result<()> {
	// Only for genuine redirects (source differs from the sandbox path);
	// real paths that happen to be missing should not be conjured up.
	if host_path.to_bytes() == sandbox_path.as_bytes() {
		return Ok(());
	}
	let host = Path::new(OsStr::from_bytes(host_path.to_bytes()));
	// If the target already exists as anything (file, directory, symlink,
	// ...), leave it untouched.
	if host.symlink_metadata().is_ok() {
		return Ok(());
	}
	let as_file = std::fs::metadata(sandbox_path)
		.map(|m| m.is_file())
		.unwrap_or(false);
	if as_file {
		if let Some(parent) = host.parent() {
			std::fs::create_dir_all(parent)?;
		}
		std::fs::OpenOptions::new()
			.create(true)
			.append(true)
			.open(host)?;
		debug!("created missing redirect target file {:?}", host);
	} else {
		std::fs::create_dir_all(host)?;
		debug!("created missing redirect target directory {:?}", host);
	}
	Ok(())
}

/// Replace the sandbox policy on startup or config reload.
fn load_config_into_sandbox(context: &Context) -> Result<(), Box<dyn std::error::Error>> {
	let cfg = Config::load(&context.config_path)?;
	let resolved_entries = cfg.parse_entries()?;
	if resolved_entries.is_empty() {
		info!(
			"config file {:?} has no rules; sandbox will start empty",
			context.config_path
		);
	}
	// Create any redirect targets that don't exist on the host yet, so the
	// bind mounts below have a source to bind from.  Done before building
	// the mount list.
	for e in &resolved_entries {
		if let Some(m) = &e.mount {
			if let Err(err) =
				create_missing_redirect_target(e.sandbox_path.as_os_str(), &m.host_path)
			{
				error!(
					"could not create redirect target {:?} for {:?}: {}",
					m.host_path, e.sandbox_path, err
				);
			}
		}
	}
	let mut entries: Vec<(&OsStr, ManagedTreeEntry)> = Vec::with_capacity(resolved_entries.len());
	let mut ignore_paths: Vec<Vec<u8>> = Vec::new();
	for e in &resolved_entries {
		// An ignore flag is independent of any mount/placeholder: a rule
		// can both grant access and pass through what it does not cover.
		if e.ignore {
			ignore_paths.push(e.sandbox_path.as_bytes().to_vec());
		}
		let entry = match (&e.mount, &e.placeholder_host_path) {
			(Some(m), _) => ManagedTreeEntry::BindMount(m.clone()),
			(None, Some(ph)) => {
				ManagedTreeEntry::Placeholder(ManagedPlaceholder::from_host_path(ph)?)
			}
			// Ignore-only rule: nothing to add to the mount tree.
			(None, None) => continue,
		};
		entries.push((e.sandbox_path.as_os_str(), entry));
	}
	let mut ignore_paths_lock = context.ignore_paths.lock().unwrap();
	fn print_errs(errs: &[(OsString, BindMountSandboxError)]) {
		for (path, err) in errs {
			error!("  {:?}: {}", path, err);
		}
	}
	let mut errs = context.sandbox.update_from_list(entries);
	if !errs.is_empty() {
		error!("errors applying config to sandbox:");
		print_errs(&errs);
		return Err(Box::new(errs.swap_remove(0).1));
	}
	*ignore_paths_lock = ignore_paths;
	Ok(())
}

/// Build a [`PrompterRequest`] describing the access request and run the
/// configured prompter program, returning its decision.  Returns `None`
/// if the prompter could not be launched or its response could not be
/// parsed (in which case the caller should fail the syscall safely).
fn prompt_for_request(
	context: &Context,
	program: &str,
	req_ctx: &mut RequestContext,
	access_request: &AccessRequest,
	checks: &[CheckCoveredResult],
) -> Option<PrompterResponse> {
	let pid = req_ctx.pid();
	let request_comm = req_ctx
		.comm()
		.map(|c| c.to_string_lossy().into_owned())
		.unwrap_or_default();
	// Open an O_PATH fd to /proc/<pid> for the prompter so it can inspect
	// the requesting process.  Passed to the child by clearing CLOEXEC in
	// `run_prompter`.
	let proc_fd = unsafe {
		libc::open(
			format!("/proc/{pid}\0").as_ptr() as *const libc::c_char,
			libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
		)
	};
	let pidfd = if proc_fd >= 0 {
		Some(proc_fd as u32)
	} else {
		debug!(
			"could not open /proc/{} to pass to prompter: {}",
			pid,
			io::Error::last_os_error()
		);
		None
	};
	let request = PrompterRequest {
		sandbox_id: context.sandbox_id,
		sandbox_cmd: context.sandbox_cmd.clone(),
		request_pid: pid as u32,
		request_comm,
		access_request,
		pidfd,
		rwx_permissions: checks.iter().map(Into::into).collect(),
		config_path: context.config_path.to_string_lossy().into_owned(),
	};
	let pass_fd = (proc_fd >= 0).then(|| unsafe { BorrowedFd::borrow_raw(proc_fd) });
	if req_ctx.still_valid().ok() != Some(true) {
		debug!("request is no longer valid; not prompting");
		if proc_fd >= 0 {
			unsafe {
				libc::close(proc_fd);
			}
		}
		return None;
	}
	let response = match run_prompter(program, &request, pass_fd) {
		Ok(r) => Some(r),
		Err(e) => {
			error!("error running prompter {:?}: {}", program, e);
			None
		}
	};
	if proc_fd >= 0 {
		unsafe {
			libc::close(proc_fd);
		}
	}
	response
}

fn apply_prompter_response(
	context: &Context,
	response: &PrompterResponse,
	op: &FsOperation,
	checks: &[CheckCoveredResult],
) -> Result<(), Box<dyn std::error::Error>> {
	let sandbox = &context.sandbox;
	let mut mapping_changed = response.reload_config;
	if response.reload_config {
		load_config_into_sandbox(context)?;
	}
	for m in &response.add_mounts {
		let path = OsStr::new(&m.mount_point);
		mapping_changed |= path.as_bytes() != m.mount.host_path.as_bytes();
		sandbox.add_or_update_mount(path, m.mount.clone())?;
		if response.auto_widen_descendant_permissions {
			sandbox.widen_descendant_permissions(path, m.mount.attrs)?;
		}
	}
	for p in &response.add_placeholders {
		let path = OsStr::new(&p.path);
		let placeholder = match (p.match_host, &p.placeholder) {
			(true, None) => match checks.iter().find(|c| c.sandbox_path == path) {
				Some(c) => c.to_placeholder()?,
				None => ManagedPlaceholder::from_host_path(&CString::new(path.as_bytes())?)?,
			},
			(false, Some(ph)) => ph.clone(),
			_ => {
				return Err(
					format!("expected either match_host or a placeholder for {:?}", path).into(),
				);
			}
		};
		mapping_changed |= matches!(placeholder, ManagedPlaceholder::Symlink(_));
		sandbox.add_or_update_placeholder(path, placeholder)?;
	}
	if response.auto_add_symlinks {
		// A new redirect can change the remaining hops. Never copy links
		// from an obsolete mapping, or ask the prompter a second time.
		if mapping_changed {
			sandbox.add_missing_symlinks(&sandbox.check_covered(op)?)?;
		} else {
			sandbox.add_missing_symlinks(checks)?;
		}
	}
	Ok(())
}

fn has_inode_permission(
	statx: &libc::statx,
	our_uid: libc::uid_t,
	our_gid: libc::gid_t,
	need_read: bool,
	need_write: bool,
	need_exec: bool,
) -> bool {
	let mode = u32::from(statx.stx_mode);
	// Linux permissions are not "cumulative".  In other words, if uid is
	// equal, the group permission is not used, etc.
	let permissions = if statx.stx_uid == our_uid {
		(mode >> 6) & 0o7
	} else if statx.stx_gid == our_gid {
		(mode >> 3) & 0o7
	} else {
		mode & 0o7
	};

	(!need_read || permissions & 0o4 != 0)
		&& (!need_write || permissions & 0o2 != 0)
		&& (!need_exec || permissions & 0o1 != 0)
}

enum Decision {
	Allow,
	Deny(i32),
	/// Leave the request to the kernel without proxying it.
	PassThrough,
}

fn decide_request(
	context: &Context,
	request: &AccessRequest,
	req_ctx: &mut RequestContext,
	denials: &mut FsTree<DenialLogNode>,
	uid: libc::uid_t,
	gid: libc::gid_t,
) -> Result<Decision, Box<dyn std::error::Error>> {
	let Operation::FsOperation(op) = request.operation() else {
		return Ok(Decision::Allow);
	};
	let mut checks = match context.sandbox.check_covered(op) {
		Ok(checks) => checks,
		Err(e) => {
			match e.kind() {
				io::ErrorKind::NotFound
				| io::ErrorKind::PermissionDenied
				| io::ErrorKind::NotADirectory => debug!("cannot resolve {op}: {e}"),
				_ if e.raw_os_error() == Some(libc::ELOOP) => debug!("cannot resolve {op}: {e}"),
				_ => error!("error resolving {op}: {e}"),
			}
			return Ok(Decision::PassThrough);
		}
	};
	if req_ctx.still_valid().ok() != Some(true) {
		return Ok(Decision::PassThrough);
	}
	// Never grant the entire host root for a request on the sandbox root.
	checks.retain(|c| c.sandbox_path != "/");
	if checks.iter().all(CheckCoveredResult::covered) {
		return Ok(Decision::Allow);
	}
	for c in checks.iter().filter(|c| !c.target_covered()) {
		if path_is_ignored(
			&context.ignore_paths.lock().unwrap(),
			c.requested_path().as_os_str().as_bytes(),
		) {
			debug!("ignored path {:?}", c.requested_path());
			return Ok(Decision::PassThrough);
		}
		info!(
			"{}[{}] need fs permission {}{}{} on {:?}",
			req_ctx
				.comm()
				.unwrap_or_else(|_| OsString::from("???"))
				.to_string_lossy(),
			req_ctx.pid(),
			if c.need_read { "r" } else { "-" },
			if c.need_write { "w" } else { "-" },
			if c.need_exec { "x" } else { "-" },
			c.sandbox_path
		);
		let d = denials.get_mut_or_insert(&c.sandbox_path, DenialLogNode::default);
		d.need_read |= c.need_read;
		d.need_write |= c.need_write;
		d.need_exec |= c.need_exec;
		if context.prompter.is_some()
			&& !matches!(op, FsOperation::FsChmod(_))
			&& c.opaque_suffix.is_none()
			&& let Some(host) = &c.host_source
			&& let Ok(st) = host
				.fd
				.statx(libc::STATX_UID | libc::STATX_GID | libc::STATX_MODE)
			&& !has_inode_permission(&st, uid, gid, c.need_read, c.need_write, c.need_exec)
		{
			debug!(
				"insufficient inode permissions for {:?}; not prompting",
				c.sandbox_path
			);
			return Ok(Decision::PassThrough);
		}
	}

	if context.permissive {
		context.sandbox.grant_access(&checks)?;
		for c in checks
			.iter()
			.filter(|c| !c.target_covered() && !c.resolve_only())
		{
			context
				.sandbox
				.widen_descendant_permissions(&c.sandbox_path, c.grant_attrs())?;
		}
	} else if let Some(program) = &context.prompter {
		let Some(response) = prompt_for_request(context, program, req_ctx, request, &checks) else {
			return Ok(Decision::Deny(libc::EPERM));
		};
		if req_ctx.still_valid().ok() != Some(true) {
			return Ok(Decision::PassThrough);
		}
		apply_prompter_response(context, &response, op, &checks)?;
		if let Action::SendError(errno) = response.action {
			return Ok(Decision::Deny(errno));
		}
	} else if checks.iter().all(CheckCoveredResult::target_covered) {
		context.sandbox.add_missing_symlinks(&checks)?;
	} else {
		return Ok(Decision::Deny(libc::EPERM));
	}
	Ok(Decision::Allow)
}

fn tracing_thread(context: &'static Context) {
	if let Err(e) = context.tracer.receive_notify_fd() {
		error!("error receiving notify fd: {}", e);
		std::process::exit(1);
	}
	let uid = unsafe { libc::getuid() };
	let gid = unsafe { libc::getgid() };
	let mut denials = FsTree::<DenialLogNode>::new();
	loop {
		if context
			.should_exit
			.load(std::sync::atomic::Ordering::Relaxed)
		{
			break;
		}
		match context.tracer.yield_request() {
			Ok(Some((request, mut req_ctx))) => {
				debug!("got request: {:?}", request);
				if req_ctx.still_valid().ok() != Some(true) {
					continue;
				}
				let decision =
					decide_request(context, &request, &mut req_ctx, &mut denials, uid, gid)
						.unwrap_or_else(|e| {
							error!("could not apply grants: {e}");
							Decision::Deny(libc::EPERM)
						});
				if req_ctx.still_valid().ok() != Some(true) {
					debug!("request is no longer valid; skipping response");
					continue;
				}
				if matches!(decision, Decision::PassThrough) {
					if let Err(e) = req_ctx.send_continue() {
						debug!("error continuing request: {}", e);
					}
					continue;
				}
				// Finalize via the sandbox, which transparently upgrades
				// the traced process's fd view on allow, or fails the
				// syscall on deny.
				let handle = context.sandbox.new_request_handle(request, req_ctx);
				let res = if let Decision::Deny(errno) = decision {
					handle.deny(errno)
				} else {
					handle.allow()
				};
				if let Err(e) = res {
					// The most common cause here is the request having
					// been invalidated by the target exiting, which is
					// benign; the dispatch logs genuine failures itself.
					debug!("error finalizing request (likely no longer valid): {}", e);
				}
			}
			Ok(None) => {
				debug!("yield_request: Ok(None)");
			}
			Err(e) => {
				debug!("error yielding request: {}", e);
				std::thread::sleep(Duration::from_millis(20));
				if let Some(pidfd) = context.pidfd.get() {
					match pidfd.is_alive() {
						Ok(alive) => {
							if !alive {
								break;
							}
						}
						Err(e) => {
							error!("error checking if child process is alive: {}", e);
						}
					}
				}
				if let AccessRequestError::InvalidSyscallData(_) = e {
					continue;
				}
				error!("yield_request: {}", e);
			}
		}
	}
	if !denials.is_empty() {
		// "Inherit access down" also when summarising denials
		let mut rules: std::collections::BTreeMap<String, String> =
			std::collections::BTreeMap::new();
		denials.fold_top_down_from(
			|path, curr, (acc_r, acc_w, acc_x)| {
				let (r, w, x) = (curr.need_read, curr.need_write, curr.need_exec);
				let is_mount = r || w || x;
				let parent_has_mount = acc_r;
				let redundant = if is_mount {
					// Read is always covered by a covering mount, so we only
					// need write/exec to also be covered for this mount to be
					// redundant.
					parent_has_mount && (!w || acc_w) && (!x || acc_x)
				} else {
					// Resolve-only placeholder: redundant once any covering
					// mount makes it resolvable.  Placeholders do not inherit
					// down (a placeholder at /home does not make a placeholder
					// at /home/user redundant).
					parent_has_mount
				};
				if !redundant {
					let mut perms = String::new();
					if is_mount {
						// A config entry must be either empty or contains
						// 'r', so always emit it for a mount.
						perms.push('r');
						if w {
							perms.push('w');
						}
						if x {
							perms.push('x');
						}
					}
					// Escape $ to $$ (our config format has special
					// handling for $)
					let path_str = String::from_utf8_lossy(path.as_bytes()).replace('$', "$$");
					rules.insert(path_str, perms);
				}
				(acc_r || is_mount, acc_w || w, acc_x || x)
			},
			(false, false, false),
			OsStr::new("/"),
		);
		// Wrap in a top-level `rules:` map so the output can be copy-pasted
		// directly into a config file.
		#[derive(serde::Serialize)]
		struct DenialsConfig<'a> {
			rules: &'a std::collections::BTreeMap<String, String>,
		}
		let yaml = serde_yaml_ng::to_string(&DenialsConfig { rules: &rules })
			.expect("serializing String->String map should not fail");
		let mut stdout = std::io::stdout().lock();
		write!(stdout, "Denials:\n{}", yaml).unwrap();
		stdout.flush().unwrap();
	}
}

fn main() {
	common::init_logger();

	let mut cli = Cli::parse();
	if cli.print_shell_hook {
		let shell = std::env::var_os("SHELL").unwrap_or_default();
		if Path::new(&shell).file_name() != Some(OsStr::new("fish")) {
			eprintln!(
				"turnstile-sandbox: unsupported shell {:?}; only fish is supported",
				shell
			);
			std::process::exit(1);
		}
		print!("{}", FISH_HOOK);
		return;
	}
	let config = cli
		.config
		.take()
		.expect("config is required unless printing the shell hook");

	if [cli.permissive, cli.prompter.is_some(), cli.qt_prompter]
		.into_iter()
		.filter(|&b| b)
		.count()
		> 1
	{
		eprintln!("--permissive, --prompter, and --qt-prompter are mutually exclusive");
		std::process::exit(1);
	}
	if cli.default_config {
		write_default_config_if_empty(&config).unwrap_or_else(|e| {
			eprintln!("Unable to write default config: {}", e);
			std::process::exit(1);
		});
	}

	let sandbox = ManagedBindMountSandbox::new(SandboxOptions {
		disable_userns: cli.block_nested_userns,
	})
	.unwrap_or_else(|e| {
		eprintln!("Unable to create sandbox: {}", e);
		std::process::exit(1);
	});
	let mut prompter = cli.prompter.clone();
	let mut qt_prompter_memfd = -1;
	if cli.qt_prompter {
		unsafe {
			qt_prompter_memfd = libc::memfd_create(
				c"qt_prompter/main.py".as_ptr(),
				libc::MFD_ALLOW_SEALING | libc::MFD_EXEC,
			);
			if qt_prompter_memfd < 0 && libc::__errno_location().read() == libc::EINVAL {
				// no MFD_EXEC?
				qt_prompter_memfd =
					libc::memfd_create(c"qt_prompter/main.py".as_ptr(), libc::MFD_ALLOW_SEALING);
			}
			if qt_prompter_memfd < 0 {
				eprintln!(
					"Unable to create memfd for qt prompter: {}",
					io::Error::last_os_error()
				);
				std::process::exit(1);
			}
		}
		let mut write_pos = 0;
		while write_pos < QT_PROMPTER_SCRIPT.len() {
			let written = unsafe {
				libc::write(
					qt_prompter_memfd,
					QT_PROMPTER_SCRIPT[write_pos..].as_ptr() as *const libc::c_void,
					QT_PROMPTER_SCRIPT.len() - write_pos,
				)
			};
			if written < 0 {
				eprintln!(
					"Unable to write qt prompter to memfd: {}",
					io::Error::last_os_error()
				);
				std::process::exit(1);
			}
			write_pos += written as usize;
		}
		unsafe {
			let res = libc::fcntl(
				qt_prompter_memfd,
				libc::F_ADD_SEALS,
				libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE,
			);
			if res < 0 {
				eprintln!(
					"Unable to seal qt prompter memfd: {}",
					io::Error::last_os_error()
				);
				std::process::exit(1);
			}
		}
		prompter = Some(format!("/proc/self/fd/{}", qt_prompter_memfd));
	}

	let context: &'static Context = Box::leak(Box::new(Context {
		sandbox,
		tracer: TurnstileTracer::new(TracerOptions::default()).unwrap_or_else(|e| {
			eprintln!("Unable to create seccomp-unotify tracer: {}", e);
			std::process::exit(1);
		}),
		pidfd: OnceLock::new(),
		should_exit: AtomicBool::new(false),
		permissive: cli.permissive,
		prompter,
		config_path: config,
		ignore_paths: Mutex::new(Vec::new()),
		sandbox_cmd: cli
			.command
			.iter()
			.map(|s| s.to_string_lossy().into_owned())
			.collect(),
		sandbox_id: cli.sandbox_id.unwrap_or_else(random_sandbox_id),
	}));

	let config_watcher = watch_config_file(&context.config_path).unwrap_or_else(|e| {
		eprintln!("Unable to watch config file: {}", e);
		std::process::exit(1);
	});
	load_config_into_sandbox(context).unwrap_or_else(|e| {
		eprintln!("Unable to load config: {}", e);
		std::process::exit(1);
	});
	let config_reload_thread = thread::spawn(move || config_reload_thread(context, config_watcher));

	let program = &cli.command[0];
	let args = &cli.command[1..];
	let mut cmd = Command::new(program);
	cmd.args(args);
	unsafe {
		if qt_prompter_memfd >= 0 {
			cmd.pre_exec(move || {
				if libc::close(qt_prompter_memfd) < 0 {
					Err(io::Error::last_os_error())
				} else {
					Ok(())
				}
			});
		}
		cmd.pre_exec(|| {
			context
				.tracer
				.install_filters(true)
				.map_err(|_| io::ErrorKind::Other.into())
		});
	}
	let tracing_thread = thread::spawn(move || tracing_thread(context));
	let res = context.sandbox.run_command(&mut cmd);
	context.tracer.close_child_sock();
	let mut res = match res {
		Ok(child) => child,
		Err(e) => {
			error!("error running command: {}", e);
			context
				.should_exit
				.store(true, std::sync::atomic::Ordering::Relaxed);
			tracing_thread.join().unwrap();
			config_reload_thread.join().unwrap();
			std::process::exit(1);
		}
	};
	let child_pid = res.id();
	info!("Spawned child process with pid {}", child_pid);
	context
		.pidfd
		.set(ProcPidFd::from_pid(child_pid).unwrap_or_else(|e| {
			eprintln!("Unable to acquire pidfd to child: {}", e);
			std::process::exit(1);
		}))
		.unwrap();
	let res = res.wait().unwrap_or_else(|e| {
		eprintln!("error calling wait() on child: {}", e);
		std::process::exit(1);
	});
	if res.success() {
		info!("Child process exited successfully");
	} else {
		error!("Child process exited with error: {:?}", res);
	}
	context
		.should_exit
		.store(true, std::sync::atomic::Ordering::Relaxed);
	tracing_thread.join().unwrap();
	config_reload_thread.join().unwrap();
}

#[cfg(test)]
mod tests {
	use super::{
		Cli, DEFAULT_CONFIG, create_missing_redirect_target, has_inode_permission, path_is_ignored,
		write_default_config_if_empty,
	};
	use clap::Parser;
	use std::ffi::CString;
	use std::os::unix::ffi::OsStrExt;

	#[test]
	fn parses_optional_sandbox_id() {
		let cli = Cli::try_parse_from([
			"turnstile-sandbox",
			"--sandbox-id",
			"12345",
			"config.yaml",
			"command",
		])
		.unwrap();
		assert_eq!(cli.sandbox_id, Some(12345));

		let cli = Cli::try_parse_from(["turnstile-sandbox", "config.yaml", "command"]).unwrap();
		assert_eq!(cli.sandbox_id, None);
	}

	#[test]
	fn writes_default_config_only_for_missing_or_empty_files() {
		let tmp = std::env::temp_dir().join(format!(
			"turnstile-default-config-test-{}",
			std::process::id()
		));
		let _ = std::fs::remove_dir_all(&tmp);
		std::fs::create_dir_all(&tmp).unwrap();

		let missing = tmp.join("missing.yaml");
		write_default_config_if_empty(&missing).unwrap();
		assert_eq!(std::fs::read(&missing).unwrap(), DEFAULT_CONFIG);

		let empty = tmp.join("empty.yaml");
		std::fs::write(&empty, "").unwrap();
		write_default_config_if_empty(&empty).unwrap();
		assert_eq!(std::fs::read(&empty).unwrap(), DEFAULT_CONFIG);

		let existing = tmp.join("existing.yaml");
		std::fs::write(&existing, "rules: {}\n").unwrap();
		write_default_config_if_empty(&existing).unwrap();
		assert_eq!(std::fs::read(&existing).unwrap(), b"rules: {}\n");

		std::fs::remove_dir_all(&tmp).unwrap();
	}

	#[test]
	fn ignore_exact_and_descendants() {
		let ignored = vec![b"/proc".to_vec(), b"/run/user/1000".to_vec()];
		assert!(path_is_ignored(&ignored, b"/proc"));
		assert!(path_is_ignored(&ignored, b"/proc/self/status"));
		assert!(path_is_ignored(&ignored, b"/run/user/1000/bus"));
		// A sibling sharing a name prefix is not under the ignored path.
		assert!(!path_is_ignored(&ignored, b"/proc2"));
		assert!(!path_is_ignored(&ignored, b"/procfoo"));
		assert!(!path_is_ignored(&ignored, b"/run/user/10001"));
		assert!(!path_is_ignored(&ignored, b"/etc"));
	}

	#[test]
	fn ignore_root_matches_everything() {
		let ignored = vec![b"/".to_vec()];
		assert!(path_is_ignored(&ignored, b"/"));
		assert!(path_is_ignored(&ignored, b"/anything/at/all"));
	}

	#[test]
	fn ignore_empty_list_matches_nothing() {
		assert!(!path_is_ignored(&[], b"/proc"));
	}

	#[test]
	fn inode_permissions_use_the_matching_mode_class() {
		let mut statx: libc::statx = unsafe { std::mem::zeroed() };
		statx.stx_uid = 1000;
		statx.stx_gid = 100;
		statx.stx_mode = 0o642;

		assert!(has_inode_permission(&statx, 1000, 999, true, true, false));
		assert!(!has_inode_permission(&statx, 1000, 100, false, false, true));
		assert!(has_inode_permission(&statx, 2000, 100, true, false, false));
		assert!(!has_inode_permission(&statx, 2000, 100, false, true, false));
		assert!(has_inode_permission(&statx, 2000, 200, false, true, false));
	}

	#[test]
	fn inode_permissions_require_every_requested_bit_from_one_class() {
		let mut statx: libc::statx = unsafe { std::mem::zeroed() };
		statx.stx_uid = 1000;
		statx.stx_gid = 100;
		statx.stx_mode = 0o421;

		assert!(has_inode_permission(&statx, 1000, 100, false, false, false));
		assert!(!has_inode_permission(&statx, 1000, 100, true, false, true));
		assert!(!has_inode_permission(&statx, 2000, 100, true, true, false));
		assert!(!has_inode_permission(&statx, 2000, 200, false, true, true));
	}

	#[test]
	fn create_redirect_target_dir_file_and_skip() {
		let tmp = std::env::temp_dir().join(format!("turnstile-rt-test-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&tmp);
		std::fs::create_dir_all(&tmp).unwrap();
		let c = |p: &std::path::Path| CString::new(p.as_os_str().as_bytes()).unwrap();

		// Sandbox path is an existing directory -> target created as a dir.
		let src_dir = tmp.join("srcdir");
		std::fs::create_dir_all(&src_dir).unwrap();
		let dst_dir = tmp.join("nested/dstdir");
		create_missing_redirect_target(src_dir.as_os_str(), &c(&dst_dir)).unwrap();
		assert!(dst_dir.is_dir());

		// Sandbox path is an existing file -> target created as a file.
		let src_file = tmp.join("srcfile");
		std::fs::write(&src_file, b"x").unwrap();
		let dst_file = tmp.join("sub/dstfile");
		create_missing_redirect_target(src_file.as_os_str(), &c(&dst_file)).unwrap();
		assert!(dst_file.is_file());

		// Not a redirect (host == sandbox) -> nothing is created.
		let none = tmp.join("nope");
		create_missing_redirect_target(none.as_os_str(), &c(&none)).unwrap();
		assert!(!none.exists());

		std::fs::remove_dir_all(&tmp).unwrap();
	}
}
