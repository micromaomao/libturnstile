//! Implementation of [`FsTree<ManagedTreeEntry>::check_covered`].
//!
//! Resolves sandbox paths in requests against the desired policy.
use std::{
	borrow::Cow,
	collections::VecDeque,
	ffi::{CStr, CString, OsStr, OsString},
	io,
	os::{
		fd::AsRawFd,
		unix::ffi::{OsStrExt, OsStringExt},
	},
	path::{Path, PathBuf},
};

use smallvec::SmallVec;

use super::{
	ManagedPlaceholder, ManagedTreeEntry, MountAttributes, PlaceholderDirData, PlaceholderFileData,
	PlaceholderSymlinkData,
	placeholders::{join_host_suffix, placeholder_default_no_metadata},
};
use crate::{
	access::fs::{
		CreateKind, ForeignFd, FsOperation, FsTarget, OriginalHandle, RwxPermission,
		readlinkat_foreign,
	},
	fstree::FsTree,
};

#[derive(Debug, Clone)]
pub struct ResolveOptions {
	/// List of host paths for which access requests to files in it becomes
	/// access requests to the whole directory.  Useful for things like
	/// `/proc`.
	pub opaque_host_paths: Vec<PathBuf>,
}

impl Default for ResolveOptions {
	fn default() -> Self {
		Self {
			opaque_host_paths: vec![PathBuf::from("/proc")],
		}
	}
}

#[derive(Debug, Clone)]
pub struct CoveredBy {
	/// The rule's sandbox path, possibly an ancestor of the accessed path.
	/// For an implicit directory this is the directory's own path.
	pub path: OsString,
	pub entry: ManagedTreeEntry,
}

#[derive(Debug)]
pub struct HostSource {
	pub path: OsString,
	/// For inspection only. Grants are on paths, not pinned inodes.
	pub fd: ForeignFd,
}

enum WalkSource {
	Host(HostSource),
	Placeholder(ManagedPlaceholder),
}

impl WalkSource {
	fn host(&self) -> Option<&HostSource> {
		match self {
			Self::Host(source) => Some(source),
			Self::Placeholder(_) => None,
		}
	}
}

#[derive(Debug)]
pub struct SymlinkHop {
	pub sandbox_path: OsString,
	pub host_path: Option<OsString>,
	pub symlink: PlaceholderSymlinkData,
	pub covered_by: Option<CoveredBy>,
}

#[derive(Debug)]
pub struct CheckCoveredResult {
	pub symlinks: Vec<SymlinkHop>,
	/// The entity requiring permission (the parent for directory entry operations).
	pub sandbox_path: OsString,
	/// A placeholder needs no host source for resolution. For a requested
	/// upgrade, this is its host counterpart if one of the same type exists.
	pub host_source: Option<HostSource>,
	pub child_name: Option<OsString>,
	/// Includes implicit directory placeholders for ancestors of policy
	/// entries. A matching entry need not grant sufficient permissions.
	pub matching_entry: Option<CoveredBy>,
	pub need_read: bool,
	pub need_write: bool,
	pub need_exec: bool,
	/// Unwalked components relative to an opaque grant, for display only.
	/// They may contain symlinks or `..` and are not part of the grant.
	pub opaque_suffix: Option<OsString>,
	// Include redirects we left via symlinks or `..` in reconciliation checks.
	pub(super) traversed: Vec<OsString>,
}

impl CheckCoveredResult {
	pub fn resolve_only(&self) -> bool {
		!self.need_read && !self.need_write && !self.need_exec
	}

	pub fn target_covered(&self) -> bool {
		match self.matching_entry.as_ref().map(|m| &m.entry) {
			Some(ManagedTreeEntry::BindMount(mp)) => {
				!(self.need_write && mp.attrs.readonly || self.need_exec && mp.attrs.noexec)
			}
			Some(ManagedTreeEntry::Placeholder(_)) => self.resolve_only(),
			None => false,
		}
	}

	/// Preserve any permissions granted by the existing rule when widening it.
	pub fn grant_attrs(&self) -> MountAttributes {
		let mut attrs = match self.matching_entry.as_ref().map(|m| &m.entry) {
			Some(ManagedTreeEntry::BindMount(mp)) => mp.attrs,
			_ => MountAttributes::ro(),
		};
		attrs.readonly &= !self.need_write;
		attrs.noexec &= !self.need_exec;
		attrs
	}

	pub fn missing_symlinks(&self) -> impl Iterator<Item = &SymlinkHop> {
		self.symlinks.iter().filter(|s| s.covered_by.is_none())
	}

	pub fn covered(&self) -> bool {
		self.target_covered() && self.missing_symlinks().next().is_none()
	}

	/// The resolved sandbox path including the leaf for directory operations.
	pub fn requested_path(&self) -> Cow<'_, Path> {
		let path = Path::new(&self.sandbox_path);
		match &self.child_name {
			Some(name) => Cow::Owned(path.join(name)),
			None => Cow::Borrowed(path),
		}
	}

	pub fn to_placeholder(&self) -> io::Result<ManagedPlaceholder> {
		if let Some(CoveredBy {
			entry: ManagedTreeEntry::Placeholder(ph),
			..
		}) = &self.matching_entry
		{
			return Ok(ph.clone());
		}
		let source = self.host_source.as_ref().ok_or(io::ErrorKind::NotFound)?;
		ManagedPlaceholder::from_fd(&source.fd)
	}
}

fn stat(fd: &ForeignFd) -> io::Result<libc::stat> {
	let mut st = unsafe { std::mem::zeroed() };
	if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
		return Err(io::Error::last_os_error());
	}
	Ok(st)
}

fn symlink_data(fd: &ForeignFd, st: &libc::stat) -> io::Result<PlaceholderSymlinkData> {
	let target = readlinkat_foreign(fd, c"")?;
	Ok(PlaceholderSymlinkData::from_stat(
		st,
		CString::new(target.into_vec())?,
	))
}

impl ManagedPlaceholder {
	/// Mirror type and metadata without dereferencing the leaf.
	pub fn from_host_path(path: &CStr) -> io::Result<Self> {
		let fd = ForeignFd::from_path_with_flags(
			path,
			libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
		)?;
		Self::from_fd(&fd)
	}

	pub fn from_fd(fd: &ForeignFd) -> io::Result<Self> {
		let st = stat(fd)?;
		Ok(match st.st_mode & libc::S_IFMT {
			libc::S_IFDIR => Self::Dir(PlaceholderDirData::from_stat(&st)),
			libc::S_IFLNK => Self::Symlink(symlink_data(fd, &st)?),
			_ => Self::File(PlaceholderFileData::from_stat(&st)),
		})
	}
}

fn open_component(dfd: i32, path: &OsStr) -> io::Result<ForeignFd> {
	let path = CString::new(path.as_bytes())?;
	let mut how: libc::open_how = unsafe { std::mem::zeroed() };
	how.flags = (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
	how.resolve = libc::RESOLVE_NO_SYMLINKS;
	let fd = unsafe {
		libc::syscall(
			libc::SYS_openat2,
			dfd,
			path.as_ptr(),
			&how,
			std::mem::size_of_val(&how),
		)
	} as i32;
	if fd < 0 {
		return Err(io::Error::last_os_error());
	}
	Ok(ForeignFd { local_fd: fd })
}

fn prepend_components(queue: &mut VecDeque<OsString>, path: &[u8]) {
	// Keep the trailing slash distinct from an explicit `.` for display.
	// Both force the preceding component to be a directory.
	if path.ends_with(b"/") {
		queue.push_front(OsString::new());
	}
	for name in path.rsplit(|&b| b == b'/').filter(|s| !s.is_empty()) {
		queue.push_front(OsStr::from_bytes(name).to_owned());
	}
}

impl FsTree<ManagedTreeEntry> {
	/// Based on this policy, check whether the given request has all its
	/// operand "covered" - i.e. this policy surfaces enough mounts with
	/// sufficient permission, or placeholder, for the file being accessed
	/// and all symlinks taken to get there.  Returns a list of results,
	/// one for each operand of the original request, containing the host
	/// path needed for accessing that target, and other information.
	///
	/// If the request reaches paths not mapped by this policy, we check
	/// for symlinks etc assuming the host path will be the same as the
	/// sandbox path.  In order words, for paths not in the policy, we
	/// return what the policy needs to expose.
	///
	/// The permission target can differ from the requested path. For
	/// example, `mkdir("/a/b")` with a missing `b` requires write access
	/// to `/a` and reports `b` as
	/// [`child_name`](CheckCoveredResult::child_name). For paths inside an
	/// [opaque directory](ResolveOptions::opaque_host_paths), the walk
	/// stops at the directory and requests access to it as a whole.
	///
	/// If any operand cannot be resolved (e.g. a missing parent or a
	/// symlink loop), the whole check returns an I/O error.
	pub fn check_covered(
		&self,
		op: &FsOperation,
		options: &ResolveOptions,
	) -> io::Result<SmallVec<[CheckCoveredResult; 2]>> {
		op.as_rwx_permissions()
			.into_iter()
			.map(|p| self.resolve_permission(op, p, options))
			.collect()
	}

	fn covering_mount<'a>(&self, path: &'a OsStr) -> Option<(&'a OsStr, &ManagedTreeEntry)> {
		self.find(path, |_, e| matches!(e, ManagedTreeEntry::BindMount(_)))
	}

	pub(super) fn matching_entry(&self, path: &OsStr) -> Option<CoveredBy> {
		// A bind mount shadows the placeholder tmpfs beneath it.
		let (path, entry) = self
			.covering_mount(path)
			.or_else(|| self.get(path).map(|e| (path, e)))?;
		Some(CoveredBy {
			path: path.to_owned(),
			entry: entry.clone(),
		})
	}

	/// Given a sandbox path, return the corresponding host path based on
	/// the current policy (or if the path is not in the policy, returns
	/// the given path as-is).
	fn mapped_path(&self, path: &OsStr) -> PathBuf {
		if let Some((base, ManagedTreeEntry::BindMount(mp))) = self.covering_mount(path) {
			OsString::from_vec(join_host_suffix(
				mp.host_path.as_bytes(),
				base.as_bytes(),
				path.as_bytes(),
			))
			.into()
		} else {
			path.into()
		}
	}

	/// Open the host source for a canonical sandbox path. Pass its immediate
	/// parent only when descending one component without crossing a mount.
	/// For the initial dfd, `..`, and mount points, pass `None` to recompute
	/// the mapping from the sandbox path rather than reversing a redirect.
	fn open_source(
		&self,
		sandbox_path: &Path,
		parent: Option<&HostSource>,
	) -> io::Result<HostSource> {
		let (host_path, fd) = match parent {
			Some(parent) => {
				let name = sandbox_path
					.file_name()
					.expect("child has a final component");
				(
					Path::new(&parent.path).join(name),
					open_component(parent.fd.as_raw_fd(), name)?,
				)
			}
			None => {
				let host_path = self.mapped_path(sandbox_path.as_os_str());
				let fd = open_component(libc::AT_FDCWD, host_path.as_os_str())?;
				(host_path, fd)
			}
		};
		Ok(HostSource {
			path: host_path.into_os_string(),
			fd,
		})
	}

	/// Reconciliation creates directories for the ancestors of nested rules,
	/// even if no such directories exist on the host. A covering bind mount
	/// hides both these directories and explicit placeholders on the tmpfs.
	fn walk_source(&self, path: &Path, parent: Option<&HostSource>) -> io::Result<WalkSource> {
		let key = path.as_os_str();
		match self.get(key) {
			Some(ManagedTreeEntry::BindMount(_)) => {
				self.open_source(path, None).map(WalkSource::Host)
			}
			Some(ManagedTreeEntry::Placeholder(ph)) if self.covering_mount(key).is_none() => {
				Ok(WalkSource::Placeholder(ph.clone()))
			}
			None if key != "/"
				&& self.has_descendants(key)
				&& self.covering_mount(key).is_none() =>
			{
				Ok(WalkSource::Placeholder(placeholder_default_no_metadata(
					true,
				)))
			}
			_ => self.open_source(path, parent).map(WalkSource::Host),
		}
	}

	/// Only look for a placeholder's host counterpart when a mount is
	/// needed. A same-named host symlink must not redirect the policy walk.
	fn upgrade_source(
		&self,
		path: &Path,
		ph: &ManagedPlaceholder,
	) -> io::Result<Option<HostSource>> {
		if matches!(ph, ManagedPlaceholder::Symlink(_)) {
			return Ok(None);
		}
		let source = match self.open_source(path, None) {
			Ok(source) => source,
			Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
			Err(e) => return Err(e),
		};
		let kind = stat(&source.fd)?.st_mode & libc::S_IFMT;
		let compatible = kind != libc::S_IFLNK
			&& (kind == libc::S_IFDIR) == matches!(ph, ManagedPlaceholder::Dir(_));
		Ok(compatible.then_some(source))
	}

	fn resolve_permission(
		&self,
		op: &FsOperation,
		p: RwxPermission,
		options: &ResolveOptions,
	) -> io::Result<CheckCoveredResult> {
		let mut path = if p.target.get_original_handle() == OriginalHandle::Root {
			PathBuf::from("/")
		} else {
			PathBuf::from(p.target.dfd().readlink()?)
		};
		if !path.is_absolute() {
			return Err(io::Error::new(
				io::ErrorKind::NotFound,
				format!("non-filesystem fd: {path:?}"),
			));
		}
		let mut remaining = VecDeque::new();
		let mut raw = p.target.path().to_bytes();
		// A trailing slash on a directory entry operation (e.g. mkdir
		// or rmdir) still requires a grant on the parent, not the leaf.
		if p.is_dir_op && !matches!(op, FsOperation::FsOpen(_)) {
			while let Some(stripped) = raw.strip_suffix(b"/") {
				raw = stripped;
			}
		}
		prepend_components(&mut remaining, raw);
		let mut symlinks = Vec::new();
		let mut traversed = Vec::new();
		let mut child_name = None;
		let mut opaque = false;
		let mut need_read = p.read || p.chdir;
		let mut need_write = p.write;
		let creating =
			p.is_dir_op && matches!(op, FsOperation::FsOpen(_) | FsOperation::FsCreate(_));

		// A relative request may already start inside an opaque directory.
		if p.target.get_original_handle() != OriginalHandle::Root {
			let mapped = self.mapped_path(path.as_os_str());
			for root in &options.opaque_host_paths {
				if let Ok(suffix) = mapped.strip_prefix(root)
					&& !suffix.as_os_str().is_empty()
				{
					let base = self
						.covering_mount(path.as_os_str())
						.map(|(p, _)| p.to_owned());
					for _ in suffix.components() {
						if base.as_deref() == Some(path.as_os_str()) {
							break;
						}
						let Some(name) = path.file_name() else { break };
						remaining.push_front(name.to_owned());
						path.pop();
					}
					opaque = true;
					break;
				}
			}
		}
		let mut source = self.walk_source(&path, None)?;
		if let Some(m) = self.matching_entry(path.as_os_str()) {
			traversed.push(m.path);
		}
		// TODO: honor RESOLVE_NO_SYMLINKS once the tracer records openat2 resolve flags.
		while let Some(name) = remaining.pop_front() {
			let host_path = source.host().map_or(path.as_path(), |s| Path::new(&s.path));
			if options
				.opaque_host_paths
				.iter()
				.any(|root| host_path.starts_with(root))
			{
				remaining.push_front(name);
				opaque = true;
				break;
			}
			if name.is_empty() || name == "." || name == ".." {
				let is_dir = match &source {
					WalkSource::Host(s) => s.fd.is_dir()?,
					WalkSource::Placeholder(ph) => matches!(ph, ManagedPlaceholder::Dir(_)),
				};
				if !is_dir {
					return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
				}
				if name == ".." {
					path.pop();
					source = self.walk_source(&path, None)?;
					if let Some(m) = self.matching_entry(path.as_os_str()) {
						traversed.push(m.path);
					}
				}
				continue;
			}
			let last = remaining.is_empty();
			// Unlink and rename always need write access to the parent, so
			// we set child_name and break.
			//
			// For mkdir and O_CREAT (creating == true), try the leaf
			// first: if it exists, mkdir returns EEXIST and open may use
			// the existing file, and we don't need to request access on
			// the parent dir.
			if last && p.is_dir_op && !creating {
				child_name = Some(name);
				break;
			}
			let next = path.join(&name);
			let child = match self.walk_source(&next, source.host()) {
				Err(e)
					if creating
						&& last
						&& e.kind() == io::ErrorKind::NotFound
						&& self.get(next.as_os_str()).is_none() =>
				{
					child_name = Some(name);
					break;
				}
				other => other?,
			};
			let link = match &child {
				_ if last && p.target.no_follow() => None,
				WalkSource::Placeholder(ManagedPlaceholder::Symlink(link)) => Some(link.clone()),
				WalkSource::Placeholder(ManagedPlaceholder::File(_)) if !last => {
					return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
				}
				WalkSource::Placeholder(_) => None,
				WalkSource::Host(s) => {
					let st = stat(&s.fd)?;
					match st.st_mode & libc::S_IFMT {
						libc::S_IFLNK => Some(symlink_data(&s.fd, &st)?),
						libc::S_IFDIR => None,
						_ if !last => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
						_ => None,
					}
				}
			};
			if let Some(symlink) = link {
				if symlinks.len() >= FsTarget::MAX_SYMLINK_DEPTH as usize {
					return Err(io::Error::from_raw_os_error(libc::ELOOP));
				}
				let target = symlink.target.as_bytes();
				if target.starts_with(b"/") {
					path = PathBuf::from("/");
					source = self.walk_source(&path, None)?;
				}
				prepend_components(&mut remaining, target);
				symlinks.push(SymlinkHop {
					covered_by: self.matching_entry(next.as_os_str()),
					sandbox_path: next.into_os_string(),
					host_path: child.host().map(|s| s.path.clone()),
					symlink,
				});
				continue;
			}
			if !last && self.get(next.as_os_str()).is_some() {
				traversed.push(next.as_os_str().to_owned());
			}
			path = next;
			source = child;
		}
		if opaque {
			need_read = true;
		} else if creating && child_name.is_none() {
			match op {
				FsOperation::FsCreate(c) if c.kind == CreateKind::Directory => need_write = false,
				FsOperation::FsOpen(o) => need_write = o.need_write,
				_ => {}
			}
		}
		let (host_source, matching_entry) = match source {
			WalkSource::Host(s) => (Some(s), self.matching_entry(path.as_os_str())),
			WalkSource::Placeholder(ph) => {
				let host = if need_read || need_write || p.exec {
					self.upgrade_source(&path, &ph)?
				} else {
					None
				};
				let entry = CoveredBy {
					path: path.as_os_str().to_owned(),
					entry: ManagedTreeEntry::Placeholder(ph),
				};
				(host, Some(entry))
			}
		};
		Ok(CheckCoveredResult {
			symlinks,
			matching_entry,
			sandbox_path: path.into_os_string(),
			host_source,
			child_name,
			need_read,
			need_write,
			need_exec: p.exec,
			opaque_suffix: opaque.then(|| remaining.make_contiguous().join(OsStr::new("/"))),
			traversed,
		})
	}

	/// Make descendant mount rules at least as permissive as `attrs`.
	/// Returns whether any rule changed.
	pub fn widen_descendant_permissions(&mut self, path: &OsStr, attrs: MountAttributes) -> bool {
		let mut changes = Vec::new();
		self.walk_subtree_top_down(path, false, |p, e| {
			if let ManagedTreeEntry::BindMount(mp) = e {
				let mut widened = mp.attrs;
				widened.readonly &= attrs.readonly;
				widened.noexec &= attrs.noexec;
				if widened != mp.attrs {
					changes.push((p.to_owned(), widened));
				}
			}
		});
		let changed = !changes.is_empty();
		for (p, new) in changes {
			if let Some(ManagedTreeEntry::BindMount(mp)) = self.get_mut(&p) {
				mp.attrs = new;
			}
		}
		changed
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{
		ManagedMountPoint,
		access::fs::{CreateOperation, OpenOperation, RenameOperation, StatOperation},
	};
	use std::{fs, os::unix::fs::symlink};

	struct Temp(PathBuf);

	impl Temp {
		fn new() -> Self {
			let path =
				std::env::temp_dir().join(format!("turnstile-walk-{}", rand::random::<u64>()));
			fs::create_dir(&path).unwrap();
			Self(path)
		}
	}

	impl Drop for Temp {
		fn drop(&mut self) {
			fs::remove_dir_all(&self.0).unwrap();
		}
	}

	fn target(path: &Path, no_follow: bool) -> FsTarget {
		FsTarget::new(
			ForeignFd::from_path(c"/").unwrap(),
			CString::new(path.as_os_str().as_bytes().strip_prefix(b"/").unwrap()).unwrap(),
			no_follow,
			OriginalHandle::Root,
		)
	}

	fn mount(tree: &mut FsTree<ManagedTreeEntry>, path: &str, host: &Path) {
		tree.insert(
			OsStr::new(path),
			ManagedTreeEntry::BindMount(ManagedMountPoint {
				host_path: CString::new(host.as_os_str().as_bytes()).unwrap(),
				attrs: MountAttributes::ro(),
			}),
		);
	}

	fn read(path: &Path) -> FsOperation {
		FsOperation::FsOpen(OpenOperation {
			target: target(path, false),
			need_read: true,
			need_write: false,
			create_mode: None,
		})
	}

	#[test]
	fn missing_link_then_covered_link_leaves_nested_redirect() {
		let root = Temp::new();
		let deps = Temp::new();
		fs::write(root.0.join("file"), b"hello").unwrap();
		symlink("../file", deps.0.join("link")).unwrap();
		symlink("/work/vendor/link", root.0.join("shortcut")).unwrap();
		let mut tree = FsTree::new();
		mount(&mut tree, "/work", &root.0);
		mount(&mut tree, "/work/vendor", &deps.0);
		let op = read(&root.0.join("shortcut"));
		let checks = tree.check_covered(&op, &ResolveOptions::default()).unwrap();
		let c = &checks[0];
		assert!(c.target_covered() && !c.covered());
		assert_eq!(c.sandbox_path, "/work/file");
		assert_eq!(c.host_source.as_ref().unwrap().path, root.0.join("file"));
		assert_eq!(
			c.symlinks[1].covered_by.as_ref().unwrap().path,
			"/work/vendor"
		);
		assert_eq!(c.missing_symlinks().count(), 1);
		let link = &c.symlinks[0];
		tree.insert(
			&link.sandbox_path,
			ManagedTreeEntry::Placeholder(ManagedPlaceholder::Symlink(link.symlink.clone())),
		);
		fs::remove_file(root.0.join("shortcut")).unwrap();
		assert!(tree.check_covered(&op, &ResolveOptions::default()).unwrap()[0].covered());
		fs::remove_file(root.0.join("file")).unwrap();
		assert!(matches!(c.to_placeholder().unwrap(), ManagedPlaceholder::File(f) if f.len == 5));
	}

	#[test]
	fn relative_dfd_and_create_semantics() {
		let base = Temp::new();
		let dir = Temp::new();
		let mut tree = FsTree::new();
		mount(&mut tree, base.0.to_str().unwrap(), &dir.0);
		let t = FsTarget::new(
			ForeignFd::from_path(&CString::new(base.0.as_os_str().as_bytes()).unwrap()).unwrap(),
			c"new".to_owned(),
			false,
			OriginalHandle::Cwd,
		);
		let op = FsOperation::FsOpen(OpenOperation {
			target: t,
			need_read: true,
			need_write: false,
			create_mode: Some(0o600),
		});
		let opts = ResolveOptions::default();
		let checks = tree.check_covered(&op, &opts).unwrap();
		let c = &checks[0];
		assert_eq!(c.sandbox_path, base.0);
		assert_eq!(c.requested_path().as_ref(), base.0.join("new"));
		assert!(c.need_write && !c.covered());
		fs::create_dir(dir.0.join("new")).unwrap();
		let existing = tree.check_covered(&op, &opts).unwrap();
		assert!(existing[0].covered() && existing[0].child_name.is_none());
		let mkdir = FsOperation::FsCreate(CreateOperation {
			target: target(&base.0.join("new"), true),
			mode: 0o700,
			kind: CreateKind::Directory,
		});
		assert!(tree.check_covered(&mkdir, &opts).unwrap()[0].resolve_only());
	}

	#[test]
	fn follow_final_and_placeholder_coverage() {
		let tmp = Temp::new();
		let link = tmp.0.join("link");
		symlink(".", &link).unwrap();
		let mut tree = FsTree::new();
		let opts = ResolveOptions::default();
		let op = FsOperation::FsReadlink(target(&link, true));
		let checks = tree.check_covered(&op, &opts).unwrap();
		assert!(checks[0].symlinks.is_empty());
		tree.insert(
			link.as_os_str(),
			ManagedTreeEntry::Placeholder(checks[0].to_placeholder().unwrap()),
		);
		assert!(tree.check_covered(&op, &opts).unwrap()[0].covered());
		let dir = FsOperation::FsStat(StatOperation {
			target: target(&link.join(""), true),
			lstat: true,
		});
		let checks = tree.check_covered(&dir, &opts).unwrap();
		assert_eq!(checks[0].sandbox_path, tmp.0);
		tree.insert(
			tmp.0.as_os_str(),
			ManagedTreeEntry::Placeholder(checks[0].to_placeholder().unwrap()),
		);
		assert!(tree.check_covered(&dir, &opts).unwrap()[0].covered());
		assert!(!tree.check_covered(&read(&link), &opts).unwrap()[0].covered());
	}

	#[test]
	fn placeholder_needs_a_host_source_only_for_an_upgrade() {
		let tmp = Temp::new();
		let file = tmp.0.join("file");
		fs::write(&file, b"host").unwrap();
		let mut tree = FsTree::new();
		let opts = ResolveOptions::default();
		tree.insert(
			file.as_os_str(),
			ManagedTreeEntry::Placeholder(placeholder_default_no_metadata(false)),
		);
		let metadata = FsOperation::FsStat(StatOperation {
			target: target(&file, false),
			lstat: false,
		});
		let checks = tree.check_covered(&metadata, &opts).unwrap();
		assert!(checks[0].covered());
		assert!(checks[0].host_source.is_none());

		let checks = tree.check_covered(&read(&file), &opts).unwrap();
		assert!(!checks[0].covered());
		assert_eq!(checks[0].host_source.as_ref().unwrap().path, file);

		fs::remove_file(&file).unwrap();
		symlink("different", &file).unwrap();
		let checks = tree.check_covered(&read(&file), &opts).unwrap();
		assert!(checks[0].host_source.is_none());
		assert!(checks[0].symlinks.is_empty());
	}

	#[test]
	fn implicit_directories_do_not_follow_host_links_or_hide_siblings() {
		let tmp = Temp::new();
		let alias = tmp.0.join("alias");
		symlink("missing", &alias).unwrap();
		let mut tree = FsTree::new();
		let opts = ResolveOptions::default();
		let mounted = alias.join("mounted");
		mount(&mut tree, mounted.to_str().unwrap(), &tmp.0);
		let checks = tree.check_covered(&read(&mounted), &opts).unwrap();
		assert!(checks[0].covered());
		assert!(checks[0].symlinks.is_empty());

		let sibling = tmp.0.join("sibling");
		fs::write(&sibling, b"host").unwrap();
		let checks = tree.check_covered(&read(&sibling), &opts).unwrap();
		assert!(!checks[0].covered());
		assert_eq!(checks[0].host_source.as_ref().unwrap().path, sibling);
	}

	#[test]
	fn synthetic_ancestors_and_shadowed_placeholders() {
		let tmp = Temp::new();
		let mut tree = FsTree::new();
		let opts = ResolveOptions::default();
		let parent = tmp.0.join("virtual");
		let child = parent.join("sub/mount");
		tree.insert(
			parent.as_os_str(),
			ManagedTreeEntry::Placeholder(placeholder_default_no_metadata(true)),
		);
		mount(&mut tree, child.to_str().unwrap(), &tmp.0);
		let metadata = FsOperation::FsStat(StatOperation {
			target: target(&parent, false),
			lstat: false,
		});
		let checks = tree.check_covered(&metadata, &opts).unwrap();
		assert!(checks[0].covered() && checks[0].host_source.is_none());
		assert!(tree.check_covered(&read(&child), &opts).unwrap()[0].covered());
		// A mount on the parent hides even explicit placeholders on the tmpfs.
		mount(&mut tree, tmp.0.to_str().unwrap(), &tmp.0);
		assert_eq!(
			tree.check_covered(&metadata, &opts).unwrap_err().kind(),
			io::ErrorKind::NotFound
		);
	}

	#[test]
	fn opaque_suffix_keeps_unwalked_link_and_request_components() {
		let tmp = Temp::new();
		symlink("/proc/self", tmp.0.join("process")).unwrap();
		let op = read(&tmp.0.join("process/fd/../status/"));
		let checks = FsTree::new()
			.check_covered(&op, &ResolveOptions::default())
			.unwrap();
		assert_eq!(checks[0].sandbox_path, "/proc");
		assert_eq!(
			checks[0].opaque_suffix.as_deref(),
			Some(OsStr::new("self/fd/../status/"))
		);
	}

	#[test]
	fn opaque_and_normal_operands_are_independent() {
		let tmp = Temp::new();
		symlink("/virtual", tmp.0.join("link")).unwrap();
		let mut tree = FsTree::new();
		mount(&mut tree, "/virtual", Path::new("/proc"));
		let op = FsOperation::FsRename(RenameOperation {
			from: target(&tmp.0.join("link/self/fd/4"), true),
			to: target(&tmp.0.join("dest"), true),
			exchange: false,
		});
		let checks = tree.check_covered(&op, &ResolveOptions::default()).unwrap();
		assert_eq!(
			checks[0].opaque_suffix.as_deref(),
			Some(OsStr::new("self/fd/4"))
		);
		assert!(checks[0].need_read && checks[0].need_write);
		assert_eq!(checks[0].sandbox_path, "/virtual");
		assert_eq!(checks[0].missing_symlinks().count(), 1);
		assert!(checks[1].opaque_suffix.is_none());
		assert_eq!(checks[1].requested_path().as_ref(), tmp.0.join("dest"));
	}

	#[test]
	fn relative_parent_crosses_a_redirect_and_reenters_policy() {
		let base = Temp::new();
		let mapped = Temp::new();
		fs::create_dir(base.0.join("mount")).unwrap();
		fs::create_dir(base.0.join("sibling")).unwrap();
		let mut tree = FsTree::new();
		mount(&mut tree, base.0.join("mount").to_str().unwrap(), &mapped.0);
		let dfd = ForeignFd::from_path(
			&CString::new(base.0.join("mount").as_os_str().as_bytes()).unwrap(),
		)
		.unwrap();
		let op = FsOperation::FsChdir(FsTarget::new(
			dfd,
			c"../sibling".to_owned(),
			false,
			OriginalHandle::Cwd,
		));
		let checks = tree.check_covered(&op, &ResolveOptions::default()).unwrap();
		assert_eq!(
			checks[0].host_source.as_ref().unwrap().path,
			base.0.join("sibling")
		);
		assert!(!checks[0].covered());
	}

	#[test]
	fn custom_opaque_directory_contains_the_starting_fd() {
		let tmp = Temp::new();
		let sub = tmp.0.join("sub");
		fs::create_dir(&sub).unwrap();
		let dfd = ForeignFd::from_path(&CString::new(sub.as_os_str().as_bytes()).unwrap()).unwrap();
		let op = FsOperation::FsStat(StatOperation {
			target: FsTarget::new(dfd, c"missing".to_owned(), false, OriginalHandle::Cwd),
			lstat: false,
		});
		let opts = ResolveOptions {
			opaque_host_paths: vec![tmp.0.clone()],
		};
		let checks = FsTree::new().check_covered(&op, &opts).unwrap();
		assert_eq!(
			checks[0].opaque_suffix.as_deref(),
			Some(OsStr::new("sub/missing"))
		);
		assert!(checks[0].need_read);
		assert_eq!(checks[0].sandbox_path, tmp.0);
	}

	#[test]
	fn widen_only_descendants_preserving_redirect_and_other_permissions() {
		let mut tree = FsTree::new();
		mount(&mut tree, "/work/editor", Path::new("/usr"));
		mount(&mut tree, "/work2", Path::new("/usr"));
		assert!(tree.widen_descendant_permissions(OsStr::new("/work"), MountAttributes::rx()));
		assert!(tree.widen_descendant_permissions(OsStr::new("/work"), MountAttributes::rw()));
		for (path, attrs) in [
			("/work/editor", MountAttributes::rwx()),
			("/work2", MountAttributes::ro()),
		] {
			let Some(ManagedTreeEntry::BindMount(mp)) = tree.get(OsStr::new(path)) else {
				panic!("missing {path}");
			};
			assert_eq!(mp.host_path.as_c_str(), c"/usr");
			assert_eq!(mp.attrs, attrs);
		}
	}

	#[test]
	fn errors_are_not_uncovered_paths() {
		let tmp = Temp::new();
		symlink("loop", tmp.0.join("loop")).unwrap();
		let tree = FsTree::new();
		for (name, errno) in [("loop", libc::ELOOP), ("missing/file", libc::ENOENT)] {
			let err = tree
				.check_covered(&read(&tmp.0.join(name)), &ResolveOptions::default())
				.unwrap_err();
			assert_eq!(err.raw_os_error(), Some(errno));
		}
	}
}
