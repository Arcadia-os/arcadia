//! Early-boot responsibilities of a real PID 1.
//!
//! In `--userspace` mode every function here is a no-op; we still call them so
//! the dev path exercises the same code shape as production.

use tracing::{debug, info, warn};

use crate::error::Result;

/// Mount the kernel pseudo-filesystems that everything else assumes exist.
///
/// Order matters: `/proc` first because tracing-subscriber and tokio both touch
/// it for thread metadata; then `/sys` for cgroup v2; then `/dev` for KVM and
/// `/run` for runtime sockets.
pub fn early_mounts() -> Result<()> {
    info!("early_mounts: stub (Month-2 P3) — will mount /proc /sys /dev /run /dev/pts");
    // Real impl uses nix::mount::mount with sensible flags:
    //   procfs at /proc, sysfs at /sys (with cgroup v2 unified hierarchy),
    //   devtmpfs at /dev, tmpfs at /run, devpts at /dev/pts.
    // Held until the buildroot image exists so we can test mount ordering against
    // the actual base layer instead of guessing flags.
    Ok(())
}

/// One-shot environment setup: hostname, urandom seed, ulimits, panic-on-oops.
pub fn seed_environment() -> Result<()> {
    debug!("seed_environment: stub");
    // Real impl:
    //   - sethostname() from /etc/arcadia/hostname or DMI.
    //   - Write urandom seed pulled from /var/lib/arcadia/seed if present.
    //   - prctl(PR_SET_CHILD_SUBREAPER, 1) so we reap orphans even pre-PID-1.
    //   - Tune /proc/sys/kernel/panic_on_oops=1, /proc/sys/kernel/panic=10.
    warn!("seed_environment: not yet wired — running on host as a normal process");
    Ok(())
}
