//! Named, persistent network namespaces — the Month-3 egress-lockdown seam.
//!
//! Phase 6's job is *only* to make the seam correct, not to implement the
//! lockdown itself (that's the security-split work Partner 2 owns). What the
//! orchestrator has to guarantee is: **every MicroVM lands in its own network
//! namespace, and that namespace is referenceable by a stable name** so the
//! egress firewall can attach rules to it out-of-band.
//!
//! ## Why a *named* netns and not just `unshare` in-process
//!
//! `unshare(CLONE_NEWNET)` moves the **calling thread** into a fresh netns.
//! Doing that inside the orchestrator's tokio process is a footgun: tokio
//! multiplexes tasks across a thread pool, so a bare `unshare` would strand
//! whichever worker thread happened to run it in the new namespace and corrupt
//! every unrelated task scheduled onto it afterwards.
//!
//! We therefore use the same mechanism `iproute2`'s `ip netns add` uses: fork a
//! throwaway child, have *it* `unshare(CLONE_NEWNET)`, then bind-mount the
//! child's `/proc/<pid>/ns/net` onto a well-known path
//! (`/run/netns/<name>`). The bind mount pins the namespace alive after the
//! child exits, and any tool (our launcher, Partner 2's `nft`/`bpf` loader,
//! or a human with `ip netns exec`) can re-enter it by `open`/`setns` on that
//! path. This keeps the netns lifecycle decoupled from the tokio runtime.
//!
//! ## Naming contract
//!
//! One netns per VM, named `arcadia-vm-<id:016x>` (see [`netns_name`]). Partner
//! 2's firewall matches on that name. The name is a single path segment under
//! [`NETNS_DIR`]; [`validate_name`] rejects anything with a `/` or `..` so a
//! workload id can never escape the directory.

#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;

use tracing::{info, warn};

use crate::error::{Error, Result};
use crate::kvm::VmId;

/// Directory where named netns bind-mounts live. Matches the `iproute2`
/// convention so `ip netns list` / `ip netns exec` interoperate with what we
/// create — deliberate, so an operator debugging a node uses familiar tools.
pub const NETNS_DIR: &str = "/run/netns";

/// A created (or to-be-created) named network namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Netns {
    /// Single path segment, e.g. `arcadia-vm-0000000000000001`.
    pub name: String,
}

impl Netns {
    /// Absolute path of the bind-mount pinning this namespace alive.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        PathBuf::from(NETNS_DIR).join(&self.name)
    }
}

/// The per-VM netns name. One namespace per MicroVM keyed on its [`VmId`], so
/// the mapping is deterministic (Partner 2 can compute the name from the id
/// without asking us) and collision-free.
#[must_use]
pub fn netns_name(id: VmId) -> String {
    format!("arcadia-vm-{:016x}", id.0)
}

/// Validate a netns name: must be a single, non-empty path segment with no
/// separators or `..`, so it can only ever name a file directly inside
/// [`NETNS_DIR`]. Pure — unit-tested without root.
///
/// # Errors
/// [`Error::Config`] if the name is empty, contains `/`, is `.`/`..`, or holds
/// a NUL byte.
pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::Config("netns name is empty".into()));
    }
    if name.contains('/') || name.contains('\0') {
        return Err(Error::Config(format!(
            "netns name {name:?} must not contain '/' or NUL"
        )));
    }
    if name == "." || name == ".." {
        return Err(Error::Config(format!("netns name {name:?} is a reserved path segment")));
    }
    Ok(())
}

/// Create a named, persistent network namespace, returning a handle to it.
///
/// Idempotent: if `/run/netns/<name>` already exists we assume a prior create
/// (or an operator's `ip netns add`) and return the handle without re-forking,
/// rather than failing on `EEXIST`. This mirrors [`crate::boot::early_mounts`]'s
/// already-mounted skip so a supervisor restart doesn't tear down live guests'
/// namespaces.
///
/// # Errors
/// - [`Error::Config`] if `name` is not a valid single path segment.
/// - [`Error::Nix`] if `fork`/`unshare`/`mount` fails, or the child signals a
///   setup error.
/// - [`Error::Io`] if the mount-point file or [`NETNS_DIR`] can't be created.
#[cfg(target_os = "linux")]
pub fn create(name: &str) -> Result<Netns> {
    validate_name(name)?;
    let handle = Netns { name: name.to_owned() };
    let target = handle.path();

    ensure_netns_dir()?;

    if target.exists() {
        info!(name, path = %target.display(), "netns already present; reusing");
        return Ok(handle);
    }

    // Create the empty file we bind-mount the namespace onto. `ip netns` does
    // the same: the mount target must exist, and a plain file is what a
    // namespace inode binds to.
    match std::fs::OpenOptions::new().create_new(true).write(true).open(&target) {
        Ok(_) => {}
        // Lost a race with a concurrent create — fine, the namespace exists.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            info!(name, "netns mount point appeared concurrently; reusing");
            return Ok(handle);
        }
        Err(e) => {
            return Err(Error::Io(e));
        }
    }

    if let Err(e) = fork_unshare_and_bind(&target) {
        // Roll back the mount-point file so a retry isn't blocked by a stale
        // empty file that the idempotency check would treat as a live netns.
        let _ = std::fs::remove_file(&target);
        return Err(e);
    }

    info!(name, path = %target.display(), "created network namespace");
    Ok(handle)
}

/// Ensure `/run/netns` exists (tmpfs `/run` is mounted by
/// [`crate::boot::early_mounts`] in PID-1 mode).
#[cfg(target_os = "linux")]
fn ensure_netns_dir() -> Result<()> {
    std::fs::create_dir_all(NETNS_DIR).map_err(Error::Io)
}

/// Fork a child that unshares a fresh net namespace; the parent bind-mounts the
/// child's `net` namespace inode onto `target` to pin it, then reaps the child.
///
/// The child does the `unshare` (so the parent's — the tokio worker's —
/// namespace is untouched) and immediately blocks on a pipe read; the parent
/// performs the bind-mount against `/proc/<child>/ns/net` while the child is
/// alive, then closes the pipe to release it.
#[cfg(target_os = "linux")]
fn fork_unshare_and_bind(target: &Path) -> Result<()> {
    use nix::sched::{unshare, CloneFlags};
    use nix::sys::wait::waitpid;
    use nix::unistd::{fork, pipe, ForkResult};

    // Pipe: parent keeps the write end; child blocks reading the read end until
    // the parent has finished the bind-mount and drops its write end (EOF).
    let (read_fd, write_fd) = pipe().map_err(Error::Nix)?;

    // SAFETY: fork in a process that (at this point) holds no locks the child
    // will touch — the child only unshares, reads one byte from a pipe, and
    // _exits. It never returns to tokio/allocator-heavy code, so the classic
    // fork-in-multithreaded-process hazards don't apply.
    match unsafe { fork() }.map_err(Error::Nix)? {
        ForkResult::Child => {
            // Child: drop the write end, put ourselves in a new netns, then
            // block until the parent finishes the bind-mount (pipe EOF).
            drop(write_fd);
            if unshare(CloneFlags::CLONE_NEWNET).is_err() {
                // Can't log safely post-fork; just exit non-zero. Parent maps
                // the exit status to an error.
                unsafe { libc::_exit(11) };
            }
            let mut buf = [0u8; 1];
            // Read blocks until parent closes its write end. Ignore result:
            // any return (EOF or error) means "parent is done, we may exit".
            let _ = nix::unistd::read(std::os::fd::AsRawFd::as_raw_fd(&read_fd), &mut buf);
            unsafe { libc::_exit(0) };
        }
        ForkResult::Parent { child } => {
            // Parent: we don't read; we only need the child pinned while we
            // bind-mount its namespace inode.
            drop(read_fd);
            let source = format!("/proc/{}/ns/net", child.as_raw());
            let bind = nix::mount::mount(
                Some(source.as_str()),
                target,
                None::<&str>,
                nix::mount::MsFlags::MS_BIND,
                None::<&str>,
            );
            // Release the child (EOF on its read) regardless of bind result so
            // we never leak a blocked child.
            drop(write_fd);
            let _ = waitpid(child, None);
            bind.map_err(Error::Nix)?;
            Ok(())
        }
    }
}

/// Remove a named network namespace: unmount the bind and delete the file.
///
/// Idempotent — a missing namespace is success (the guest it belonged to is
/// gone, which is the desired end state).
///
/// # Errors
/// [`Error::Nix`] if `umount` fails for a reason other than "not mounted".
#[cfg(target_os = "linux")]
pub fn remove(name: &str) -> Result<()> {
    validate_name(name)?;
    let target = PathBuf::from(NETNS_DIR).join(name);
    if !target.exists() {
        return Ok(());
    }
    // Detach the bind mount. MNT_DETACH so a busy namespace (a process still
    // has it open) unmounts lazily instead of returning EBUSY.
    match nix::mount::umount2(&target, nix::mount::MntFlags::MNT_DETACH) {
        // Ok = unmounted; EINVAL = not a mount point (already unmounted) — both
        // are the desired "no longer mounted" end state, so tolerate them.
        Ok(()) | Err(nix::errno::Errno::EINVAL) => {}
        Err(e) => return Err(Error::Nix(e)),
    }
    if let Err(e) = std::fs::remove_file(&target) {
        warn!(name, error = %e, "netns: could not remove mount-point file");
    }
    Ok(())
}

/// Non-Linux stub: no network namespaces off Linux.
#[cfg(not(target_os = "linux"))]
pub fn create(name: &str) -> Result<Netns> {
    validate_name(name)?;
    warn!(name, "network::namespace::create: no-op on non-Linux host");
    Ok(Netns { name: name.to_owned() })
}

/// Non-Linux stub.
#[cfg(not(target_os = "linux"))]
pub fn remove(name: &str) -> Result<()> {
    validate_name(name)?;
    warn!(name, "network::namespace::remove: no-op on non-Linux host");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_is_deterministic_and_hex_padded() {
        assert_eq!(netns_name(VmId(1)), "arcadia-vm-0000000000000001");
        assert_eq!(netns_name(VmId(0xdead_beef)), "arcadia-vm-00000000deadbeef");
    }

    #[test]
    fn generated_names_are_always_valid() {
        for id in [0u64, 1, 42, u64::MAX] {
            validate_name(&netns_name(VmId(id))).unwrap();
        }
    }

    #[test]
    fn validate_rejects_traversal_and_separators() {
        assert!(validate_name("").is_err());
        assert!(validate_name("..").is_err());
        assert!(validate_name(".").is_err());
        assert!(validate_name("a/b").is_err());
        assert!(validate_name("../escape").is_err());
        assert!(validate_name("nul\0byte").is_err());
    }

    #[test]
    fn path_lives_under_netns_dir() {
        let ns = Netns { name: netns_name(VmId(7)) };
        assert_eq!(ns.path(), PathBuf::from("/run/netns/arcadia-vm-0000000000000007"));
        assert!(ns.path().starts_with(NETNS_DIR));
    }
}
