//! cgroup v2 (unified hierarchy) helpers.
//!
//! Arcadia uses cgroup v2 exclusively. The v1 hierarchy is intentionally
//! unsupported — splitting controllers across mountpoints makes the netns +
//! cpuset + io coupling we rely on for Month-3 either impossible or racy.
//!
//! The functions here are pure-ish: they read `/proc/mounts`, write the
//! cgroup virtual filesystem, and return typed errors. Nothing is cached
//! across calls — callers (today `bootstrap`) decide what to memoise.
//!
//! ## Userspace mode contract
//!
//! Every write returns `Error::Sched` on `EACCES`/`EPERM`. The caller is
//! responsible for the loud-or-quiet policy: PID-1 mode treats any failure
//! here as fatal; `--userspace` mode logs and continues.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use tracing::{debug, warn};

use crate::error::{Error, Result};

/// A detected cgroup v2 unified hierarchy. Today we only care about the mount
/// point; future fields (controllers, parent slice) can hang off this struct
/// without churning callers.
#[derive(Debug, Clone)]
pub struct CgroupV2 {
    pub mount_point: PathBuf,
}

impl CgroupV2 {
    /// Path to a child slice rooted at this hierarchy.
    pub fn slice_path(&self, slice_name: &str) -> PathBuf {
        self.mount_point.join(slice_name)
    }
}

/// Parse `/proc/mounts` for the cgroup v2 unified mount.
///
/// Returns `Error::Sched("cgroup v2 not mounted ...")` if no `cgroup2` entry
/// exists. We deliberately don't fall back to v1: the rest of the orchestrator
/// assumes unified-hierarchy semantics.
pub fn detect() -> Result<CgroupV2> { detect_from(Path::new("/proc/mounts")) }

/// Same as [`detect`] but reads from a caller-provided path. Unit tests use
/// this to feed synthetic `/proc/mounts` fixtures.
pub fn detect_from(mounts_file: &Path) -> Result<CgroupV2> {
    let raw = fs::read_to_string(mounts_file).map_err(|e| {
        Error::Sched(format!("read {}: {e}", mounts_file.display()))
    })?;

    for line in raw.lines() {
        // /proc/mounts format: <src> <mount-point> <fstype> <opts> <dump> <pass>
        let mut fields = line.split_whitespace();
        let Some(_src) = fields.next() else { continue };
        let Some(mount_point) = fields.next() else { continue };
        let Some(fstype) = fields.next() else { continue };
        if fstype == "cgroup2" {
            let pb = PathBuf::from(decode_mount_field(mount_point));
            debug!(mount_point = %pb.display(), "cgroup v2 detected");
            return Ok(CgroupV2 { mount_point: pb });
        }
    }

    Err(Error::Sched(
        "cgroup v2 not mounted (need unified hierarchy at e.g. /sys/fs/cgroup)".into(),
    ))
}

/// `/proc/mounts` octal-escapes whitespace and a few other bytes. Decode
/// `\\040` (space), `\\011` (tab), `\\012` (newline), `\\134` (backslash).
fn decode_mount_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let triplet: String = chars.by_ref().take(3).collect();
        match triplet.as_str() {
            "040" => out.push(' '),
            "011" => out.push('\t'),
            "012" => out.push('\n'),
            "134" => out.push('\\'),
            other => {
                out.push('\\');
                out.push_str(other);
            }
        }
    }
    out
}

/// Idempotently create the Arcadia slice and enable the controllers we need.
///
/// - Creates `{mount}/{slice_name}/` if missing.
/// - Writes `+cpuset +cpu +memory +io` into the *parent's*
///   `cgroup.subtree_control` so the new slice can use those controllers.
///
/// Returns the absolute slice path on success.
pub fn ensure_slice(cg: &CgroupV2, slice_name: &str) -> Result<PathBuf> {
    if slice_name.is_empty() || slice_name.contains('/') {
        return Err(Error::Sched(format!(
            "invalid slice name {slice_name:?} (must be a single path segment)"
        )));
    }

    let slice = cg.slice_path(slice_name);

    // Enable controllers on the parent first; cgroup v2 requires this before
    // the child sub-directory can write to controller files.
    enable_subtree_controllers(&cg.mount_point, "+cpuset +cpu +memory +io")?;

    match fs::create_dir(&slice) {
        Ok(()) => debug!(path = %slice.display(), "created cgroup slice"),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            debug!(path = %slice.display(), "cgroup slice already exists");
        }
        Err(e) => {
            return Err(Error::Sched(format!(
                "create slice {}: {e}",
                slice.display()
            )));
        }
    }

    Ok(slice)
}

/// Write `value` to `{cgroup_dir}/cgroup.subtree_control`. The kernel parses
/// the file as a space-separated list of `+ctl` / `-ctl` tokens.
fn enable_subtree_controllers(cgroup_dir: &Path, value: &str) -> Result<()> {
    let path = cgroup_dir.join("cgroup.subtree_control");
    write_cgroup_file(&path, value)
}

/// Write a comma-separated CPU list to `cpuset.cpus`.
///
/// Format example: `[0, 2, 3, 4]` -> `0,2-4`. We collapse contiguous runs to
/// keep the file short (the kernel accepts both forms; ranges are nicer for
/// `cat`-debugging).
pub fn set_cpus(slice: &Path, cpus: &[u32]) -> Result<()> {
    if cpus.is_empty() {
        return Err(Error::Sched(
            "set_cpus called with empty cpu set (would orphan all tasks)".into(),
        ));
    }
    let mut sorted: Vec<u32> = cpus.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let encoded = encode_cpu_list(&sorted);
    write_cgroup_file(&slice.join("cpuset.cpus"), &encoded)?;
    // cpuset.mems is required to be non-empty before tasks can be migrated
    // into a cpuset-enabled cgroup. We seed it with NUMA node 0 because the
    // commodity-hardware deployment target is single-socket today; the topology
    // module will widen this once we land NUMA-aware placement.
    write_cgroup_file(&slice.join("cpuset.mems"), "0")?;
    Ok(())
}

/// Write `weight` to `cpu.weight`. cgroup v2 normalises weight to `[1, 10000]`
/// with the default being 100.
pub fn set_cpu_weight(slice: &Path, weight: u32) -> Result<()> {
    if !(1..=10_000).contains(&weight) {
        return Err(Error::Sched(format!(
            "cpu.weight {weight} out of range [1, 10000]"
        )));
    }
    write_cgroup_file(&slice.join("cpu.weight"), &weight.to_string())
}

/// Move the calling thread into the slice by writing its TID to `cgroup.threads`.
/// Use `cgroup.procs` for whole-process attachment instead.
pub fn attach_current_thread(slice: &Path) -> Result<()> {
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    write_cgroup_file(&slice.join("cgroup.threads"), &tid.to_string())
}

fn write_cgroup_file(path: &Path, value: &str) -> Result<()> {
    match fs::write(path, value) {
        Ok(()) => {
            debug!(path = %path.display(), value, "cgroup write");
            Ok(())
        }
        Err(e) => {
            let kind = e.kind();
            // PermissionDenied / readonly filesystem are the dev-mode failure
            // modes; surface a typed error so the caller's policy decides.
            warn!(path = %path.display(), value, ?kind, error = %e, "cgroup write failed");
            Err(Error::Sched(format!(
                "write {}={value}: {e}",
                path.display()
            )))
        }
    }
}

/// Collapse a sorted, deduplicated CPU list to range-form: `[0,2,3,4,7]` -> `0,2-4,7`.
pub(crate) fn encode_cpu_list(sorted: &[u32]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < sorted.len() {
        if !out.is_empty() {
            out.push(',');
        }
        let start = sorted[i];
        let mut end = start;
        while i + 1 < sorted.len() && sorted[i + 1] == end + 1 {
            end = sorted[i + 1];
            i += 1;
        }
        if start == end {
            out.push_str(&start.to_string());
        } else {
            out.push_str(&format!("{start}-{end}"));
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn detects_cgroup2_mount() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(
            f,
            "cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime 0 0"
        )
        .unwrap();
        let cg = detect_from(f.path()).unwrap();
        assert_eq!(cg.mount_point, PathBuf::from("/sys/fs/cgroup"));
    }

    #[test]
    fn missing_cgroup2_is_typed_error() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(f, "tmpfs /tmp tmpfs rw 0 0").unwrap();
        let err = detect_from(f.path()).unwrap_err();
        assert!(matches!(err, Error::Sched(_)));
    }

    #[test]
    fn decodes_escaped_mount_field() {
        let mut f = NamedTempFile::new().unwrap();
        // Path with embedded space, octal-escaped per /proc/mounts convention.
        writeln!(f, "cgroup2 /sys/fs/cg\\040root cgroup2 rw 0 0").unwrap();
        let cg = detect_from(f.path()).unwrap();
        assert_eq!(cg.mount_point, PathBuf::from("/sys/fs/cg root"));
    }

    #[test]
    fn cpu_list_encoding_collapses_runs() {
        assert_eq!(encode_cpu_list(&[0, 2, 3, 4, 7]), "0,2-4,7");
        assert_eq!(encode_cpu_list(&[1]), "1");
        assert_eq!(encode_cpu_list(&[0, 1, 2, 3]), "0-3");
        assert_eq!(encode_cpu_list(&[0, 2, 4, 6]), "0,2,4,6");
    }

    #[test]
    fn slice_name_rejects_subpaths() {
        let cg = CgroupV2 { mount_point: PathBuf::from("/sys/fs/cgroup") };
        let err = ensure_slice(&cg, "foo/bar").unwrap_err();
        assert!(matches!(err, Error::Sched(_)));
    }

    #[test]
    fn empty_cpu_set_rejected() {
        let err = set_cpus(Path::new("/tmp/unused"), &[]).unwrap_err();
        assert!(matches!(err, Error::Sched(_)));
    }

    #[test]
    fn cpu_weight_range_enforced() {
        assert!(set_cpu_weight(Path::new("/tmp/unused"), 0).is_err());
        assert!(set_cpu_weight(Path::new("/tmp/unused"), 10_001).is_err());
    }
}
