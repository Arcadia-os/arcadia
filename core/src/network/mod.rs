//! Networking interop with Partner 2's smoltcp stack.
//!
//! Partner 2 owns the actual UDP streaming stack, NVMe drivers, and vNIC
//! configuration (per Mike's Month-2 split). This module is the kernel-side
//! seam: it provides the integration points Partner 2 plugs into, and nothing
//! more. Keep it small to avoid stepping on their work.

use tracing::info;

use crate::error::Result;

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
