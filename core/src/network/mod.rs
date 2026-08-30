//! Networking interop with Partner 2's smoltcp stack.
//!
//! Partner 2 owns the actual UDP streaming stack, NVMe drivers, and vNIC
//! configuration (per Mike's Month-2 split). This module is the kernel-side
//! seam: it provides the integration points Partner 2 plugs into, and nothing
//! more. Keep it small to avoid stepping on their work.

pub mod classify;
pub mod namespace;

use tracing::info;

use crate::error::Result;
use crate::kvm::VmId;

pub use classify::{classify, ClassId, EgressClass};
pub use namespace::{netns_name, Netns};

/// Stable handle Partner 2 can target when plumbing smoltcp into the daemon.
pub struct NetworkSeam {
    _private: (),
}

impl NetworkSeam {
    pub fn new() -> Result<Self> {
        info!("network seam initialised (Partner 2 owns smoltcp implementation)");
        Ok(Self { _private: () })
    }
}

/// Everything the launch path needs to place one MicroVM into its own,
/// firewall-ready network namespace. Returned by [`provision_vm`].
///
/// This is the Phase-6 hand-off object: the kernel side (us) creates the
/// namespace and computes the classification; Partner 2's egress firewall
/// consumes [`VmNetwork::egress`] to attach its eBPF/`nft` policy. Nothing here
/// *enforces* a policy — that's deliberately out of scope for the seam.
#[derive(Debug, Clone)]
pub struct VmNetwork {
    /// The created (or reused) named network namespace.
    pub netns:  Netns,
    /// Classification handle for the egress firewall (class id + cgroup path).
    pub egress: EgressClass,
}

/// Provision the per-VM network seam: create the VM's named netns and derive
/// its egress classification. Idempotent (namespace create is), so a supervisor
/// restart re-attaching to a live guest is safe.
///
/// `slice` is the Arcadia cgroup v2 slice name (e.g. `arcadia.slice`) used to
/// locate the VM's leaf cgroup for the firewall attach point.
///
/// # Errors
/// Propagates [`namespace::create`] failures ([`crate::error::Error::Config`]
/// on a bad name, [`crate::error::Error::Nix`]/[`crate::error::Error::Io`] on a
/// syscall failure).
pub fn provision_vm(id: VmId, slice: &str) -> Result<VmNetwork> {
    let netns = namespace::create(&netns_name(id))?;
    let egress = classify(id, slice);
    info!(
        vm = id.0,
        netns = %netns.name,
        class = %egress.class_id,
        cgroup = %egress.cgroup_path.display(),
        "provisioned per-VM network namespace + egress class",
    );
    Ok(VmNetwork { netns, egress })
}

/// Tear down a VM's network namespace. The egress classification is pure data
/// (nothing to free); only the netns bind-mount needs removing.
///
/// # Errors
/// Propagates [`namespace::remove`] failures.
pub fn teardown_vm(id: VmId) -> Result<()> {
    namespace::remove(&netns_name(id))
}
