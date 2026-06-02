//! AF_XDP backend skeleton.
//!
//! Phase-2 deliverable is the **type surface** — the structs and `impl` blocks
//! that downstream code will call. The packet path lands in Phase 3 once we
//! have a NIC + queue allocation contract with Partner 2.
//!
//! The real implementation will depend on `xsk-rs` from the rust-vmm orbit;
//! we don't pull it in here so `cargo check --features af-xdp` keeps working
//! on CI boxes without XDP support. When `xsk-rs` is added, swap the
//! placeholder `UmemHandle` / `RingHandle` aliases for the real types.

use async_trait::async_trait;

use crate::config::ZeroCopyKind;
use crate::error::{Error, Result};
use crate::zerocopy::{Direction, Frame, ZeroCopyChannel};

/// Opaque handle for the UMEM (user-mode memory). Real impl wraps
/// `xsk_rs::Umem`; the placeholder type keeps the trait surface stable.
#[derive(Debug)]
pub struct UmemHandle {
    pub frame_size: u32,
    pub frame_count: u32,
}

/// One TX/RX ring pair on a specific NIC queue.
#[derive(Debug)]
pub struct RingHandle {
    pub ifname:   String,
    pub queue_id: u32,
}

/// AF_XDP-backed [`ZeroCopyChannel`].
#[allow(dead_code)] // fields populated by `open`, read by the (yet-to-land) packet path
pub struct XdpChannel {
    umem:    UmemHandle,
    rx_ring: RingHandle,
    tx_ring: RingHandle,
}

impl XdpChannel {
    /// Open AF_XDP sockets on `ifname:queue_id` with a UMEM sized for
    /// `frame_count` × `frame_size` bytes. Returns `Error::Unsupported` until
    /// the `xsk-rs`-backed implementation lands.
    pub fn open(ifname: &str, queue_id: u32, frame_size: u32, frame_count: u32) -> Result<Self> {
        // Placeholder so the signature is stable. Real impl will:
        //   1. `Umem::new` with `frame_size * frame_count` bytes mmaped.
        //   2. `Socket::new(ifname, queue_id, umem, ...)` — bind RX/TX rings.
        //   3. Pre-fill the fill ring with all frames so RX has buffers.
        let _ = (ifname, queue_id, frame_size, frame_count);
        Err(Error::Unsupported("af-xdp packet path lands in Phase 3"))
    }
}

#[async_trait]
impl ZeroCopyChannel for XdpChannel {
    fn kind(&self) -> ZeroCopyKind { ZeroCopyKind::AfXdp }

    async fn send(&self, _dir: Direction, _frame: Frame) -> Result<()> {
        Err(Error::Unsupported("af-xdp send: not implemented until Phase 3"))
    }

    async fn recv(&self) -> Result<(Direction, Frame)> {
        Err(Error::Unsupported("af-xdp recv: not implemented until Phase 3"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_returns_unsupported_for_now() {
        let r = XdpChannel::open("lo", 0, 4096, 1024);
        assert!(matches!(r, Err(Error::Unsupported(_))));
    }
}
