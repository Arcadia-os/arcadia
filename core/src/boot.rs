//! Early-boot responsibilities of a real PID 1.
//!
//! In `--userspace` mode the daemon never calls these (see
//! [`crate::Daemon::bootstrap`]); they run only when `arcadia-init` is the real
//! PID 1 inside a stripped image. The work is split into a pure *plan* (the mount
//! table — testable without root) and its *execution* (the `mount(2)` calls), so
//! ordering and flags are asserted in unit tests and only the thin syscall layer
//! needs a real kernel.

#[cfg(target_os = "linux")]
use nix::mount::MsFlags;
use tracing::{debug, info, warn};

use crate::error::Result;

/// One pseudo-filesystem to mount. Fields mirror `mount(2)`'s arguments; `mkdir`
/// asks us to create the mount point first (some targets like `/dev/pts` live
/// under a freshly-mounted `/dev`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountSpec {
    pub source: &'static str,
    pub target: &'static str,
    pub fstype: &'static str,
    /// `mount(2)` data string (fs-specific options), empty for none.
    pub data:   &'static str,
    /// Create `target` (and parents) before mounting.
    pub mkdir:  bool,
}

/// The kernel pseudo-filesystems every other subsystem assumes exist, in
/// dependency order.
///
/// `/proc` first because tracing-subscriber and tokio both read it for thread
/// metadata; then `/sys` for the cgroup v2 unified hierarchy; `/dev` (devtmpfs)
/// for `/dev/kvm`; `/dev/pts` under it for PTYs; `/run` (tmpfs) for the per-VM
/// API sockets `kvm::ch` puts under `/run/arcadia`.
///
/// Kept as a pure function so the ordering + flags are unit-tested without
/// touching the kernel.
#[must_use]
pub const fn mount_plan() -> &'static [MountSpec] {
    &[
        MountSpec { source: "proc",     target: "/proc",     fstype: "proc",     data: "",             mkdir: false },
        MountSpec { source: "sysfs",    target: "/sys",      fstype: "sysfs",    data: "",             mkdir: false },
        MountSpec { source: "devtmpfs", target: "/dev",      fstype: "devtmpfs", data: "mode=0755",    mkdir: false },
        MountSpec { source: "devpts",   target: "/dev/pts",  fstype: "devpts",   data: "gid=5,mode=620", mkdir: true },
        MountSpec { source: "tmpfs",    target: "/run",      fstype: "tmpfs",    data: "mode=0755",    mkdir: false },
    ]
}

/// Flags shared by every pseudo-fs mount: no setuid bits and no device nodes
/// from these mounts except `/dev` itself. `/dev` needs device nodes, so it's
/// handled specially in [`flags_for`].
#[cfg(target_os = "linux")]
fn flags_for(spec: &MountSpec) -> MsFlags {
    let mut flags = MsFlags::MS_NOSUID;
    // Everything but /dev (devtmpfs) should refuse device nodes; /dev is the
    // whole point of devtmpfs so it keeps them. `/proc` and `/sys` also get
    // NOEXEC — nothing should execute out of them.
    if spec.fstype != "devtmpfs" {
        flags |= MsFlags::MS_NODEV;
    }
    if matches!(spec.fstype, "proc" | "sysfs") {
        flags |= MsFlags::MS_NOEXEC;
    }
    flags
}

/// Mount the kernel pseudo-filesystems that everything else assumes exist.
///
/// Idempotent: a target already present in `/proc/mounts` is skipped, so
/// re-running on a partially-set-up host (or a guest image that pre-mounts
/// `/proc`) is safe rather than an `EBUSY` failure.
///
/// # Errors
/// [`crate::error::Error::Nix`] if a `mount(2)` call fails for a target that
/// wasn't already mounted, or [`crate::error::Error::Io`] if a mount-point
/// directory can't be created.
#[cfg(target_os = "linux")]
pub fn early_mounts() -> Result<()> {
    let already = mounted_targets();
    for spec in mount_plan() {
        if already.contains(spec.target) {
            debug!(target = spec.target, "early_mounts: already mounted, skipping");
            continue;
        }
        if spec.mkdir {
            std::fs::create_dir_all(spec.target).map_err(crate::error::Error::from)?;
        }
        let flags = flags_for(spec);
        let data = (!spec.data.is_empty()).then_some(spec.data);
        nix::mount::mount(
            Some(spec.source),
            spec.target,
            Some(spec.fstype),
            flags,
            data,
        )?;
        info!(target = spec.target, fstype = spec.fstype, "early_mounts: mounted");
    }
    Ok(())
}

/// Non-Linux stub so the crate builds on dev macs. Never called in practice
/// (`--userspace` skips it, and PID-1 mode only exists on Linux).
#[cfg(not(target_os = "linux"))]
pub fn early_mounts() -> Result<()> {
    warn!("early_mounts: no-op on non-Linux host");
    Ok(())
}

/// Set of currently-mounted target paths, read from `/proc/mounts`. If `/proc`
/// isn't up yet the read fails and we return an empty set — meaning "nothing is
/// mounted", which makes the first `/proc` mount proceed (correct: it's the
/// bootstrap case).
#[cfg(target_os = "linux")]
fn mounted_targets() -> std::collections::HashSet<String> {
    let Ok(text) = std::fs::read_to_string("/proc/mounts") else {
        return std::collections::HashSet::new();
    };
    parse_mount_targets(&text)
}

/// Parse the second whitespace field (mount point) of each `/proc/mounts` line.
/// Split out so it's unit-testable against a fixture.
#[cfg(target_os = "linux")]
fn parse_mount_targets(mounts: &str) -> std::collections::HashSet<String> {
    mounts
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .map(ToOwned::to_owned)
        .collect()
}

/// One-shot environment setup: subreaper, hostname, panic-on-oops tuning.
///
/// # Errors
/// [`crate::error::Error::Nix`] if `prctl(PR_SET_CHILD_SUBREAPER)` fails.
#[cfg(target_os = "linux")]
pub fn seed_environment() -> Result<()> {
    // Become the subreaper so orphaned descendants of our launched hypervisors
    // reparent to us and our SIGCHLD reaper (supervisor::reap_zombies) collects
    // them, even before we're literally PID 1. Cheap and always safe.
    set_child_subreaper()?;

    // panic-on-oops / bounded panic reboot: a kernel oops on a node running
    // untrusted workloads should fail closed (reboot), not limp on in an
    // undefined state. Best-effort — a read-only /proc/sys (e.g. a locked-down
    // guest) shouldn't abort boot, so we log and continue.
    for (knob, value) in [("/proc/sys/kernel/panic_on_oops", "1"), ("/proc/sys/kernel/panic", "10")] {
        if let Err(e) = std::fs::write(knob, value) {
            warn!(knob, error = %e, "seed_environment: could not tune kernel knob");
        }
    }

    info!("seed_environment: subreaper set, panic-on-oops tuned");
    Ok(())
}

/// `prctl(PR_SET_CHILD_SUBREAPER, 1)`. Split out so `seed_environment` reads
/// cleanly and the unsafe libc call is isolated behind one documented fn.
#[cfg(target_os = "linux")]
fn set_child_subreaper() -> Result<()> {
    // SAFETY: prctl with PR_SET_CHILD_SUBREAPER takes a single scalar arg and
    // has no memory-safety preconditions; the remaining args are ignored for
    // this option. Returns -1/errno on failure, which nix maps to Err.
    let rc = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if rc == -1 {
        return Err(nix::errno::Errno::last().into());
    }
    Ok(())
}

/// Non-Linux stub.
#[cfg(not(target_os = "linux"))]
pub fn seed_environment() -> Result<()> {
    warn!("seed_environment: no-op on non-Linux host");
    Ok(())
}

/// What PID 1 should do when its supervisor loop returns. In production, PID 1
/// returning is a kernel panic, so we must explicitly hand control to
/// `reboot(2)` instead of falling off the end of `main`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownAction {
    /// Clean operator-requested shutdown → power the machine off.
    PowerOff,
    /// Warm restart (default for a recovered fault).
    Reboot,
}

/// Hand control to the kernel to power off or reboot.
///
/// **Only valid as real PID 1** — `reboot(2)` requires `CAP_SYS_BOOT` and takes
/// the whole machine down. Never returns on success; a failure (e.g. missing
/// capability in a test/container) is surfaced so the caller can fall back to a
/// plain exit.
///
/// # Errors
/// [`crate::error::Error::Nix`] if the `reboot(2)` syscall is rejected (typically
/// `EPERM` when not actually PID 1 / lacking `CAP_SYS_BOOT`).
#[cfg(target_os = "linux")]
pub fn shutdown_system(action: ShutdownAction) -> Result<std::convert::Infallible> {
    use nix::sys::reboot::{reboot, RebootMode};
    // Flush is best-effort; the kernel also syncs on reboot, but an explicit
    // sync narrows the window for the audit log / per-VM state on /run.
    nix::unistd::sync();
    let mode = match action {
        ShutdownAction::PowerOff => RebootMode::RB_POWER_OFF,
        ShutdownAction::Reboot   => RebootMode::RB_AUTOBOOT,
    };
    warn!(?action, "arcadia-init: handing control to reboot(2)");
    // reboot(2) returns `Result<Infallible>`: on success it never returns, so
    // the Ok arm's value can only be produced by the (impossible) success path
    // and is matched away; a real return is always the Err(Errno) case.
    match reboot(mode) {
        Ok(never) => match never {},
        Err(errno) => Err(errno.into()),
    }
}

/// Non-Linux stub — no machine to reboot in dev.
#[cfg(not(target_os = "linux"))]
pub fn shutdown_system(action: ShutdownAction) -> Result<std::convert::Infallible> {
    warn!(?action, "shutdown_system: no-op on non-Linux host");
    Err(crate::error::Error::Unsupported("reboot unsupported on this platform"))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn plan_is_in_dependency_order() {
        let plan = mount_plan();
        let targets: Vec<&str> = plan.iter().map(|s| s.target).collect();
        // /proc before everything (tracing/tokio need it); /dev before /dev/pts.
        assert_eq!(targets.first(), Some(&"/proc"));
        let dev = targets.iter().position(|t| *t == "/dev").unwrap();
        let pts = targets.iter().position(|t| *t == "/dev/pts").unwrap();
        assert!(dev < pts, "/dev must be mounted before /dev/pts");
    }

    #[test]
    fn only_devpts_needs_mkdir() {
        for spec in mount_plan() {
            assert_eq!(
                spec.mkdir,
                spec.target == "/dev/pts",
                "only /dev/pts should require mkdir (its parent /dev is freshly mounted): {spec:?}"
            );
        }
    }

    #[test]
    fn dev_keeps_device_nodes_others_dont() {
        for spec in mount_plan() {
            let flags = flags_for(spec);
            if spec.fstype == "devtmpfs" {
                assert!(!flags.contains(MsFlags::MS_NODEV), "/dev must allow device nodes");
            } else {
                assert!(flags.contains(MsFlags::MS_NODEV), "{} should be nodev", spec.target);
            }
            // Nothing should ever allow setuid from a pseudo-fs mount.
            assert!(flags.contains(MsFlags::MS_NOSUID), "{} should be nosuid", spec.target);
        }
    }

    #[test]
    fn proc_and_sys_are_noexec() {
        for spec in mount_plan() {
            let noexec = flags_for(spec).contains(MsFlags::MS_NOEXEC);
            assert_eq!(noexec, matches!(spec.fstype, "proc" | "sysfs"), "{}", spec.target);
        }
    }

    #[test]
    fn parses_mount_targets_from_proc_fixture() {
        let fixture = "\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /run tmpfs rw,nosuid,nodev 0 0";
        let set = parse_mount_targets(fixture);
        assert!(set.contains("/proc"));
        assert!(set.contains("/sys"));
        assert!(set.contains("/run"));
        assert!(!set.contains("/dev"));
        assert_eq!(set.len(), 3);
    }

    #[test]
    fn empty_mounts_parses_to_empty_set() {
        assert!(parse_mount_targets("").is_empty());
    }
}
