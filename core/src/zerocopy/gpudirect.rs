//! GPUDirect RDMA backend — datacenter-tier fallback.
//!
//! Type surface only. Real implementation requires Mellanox/ConnectX +
//! a data-center Nvidia GPU; we don't expect that hardware in any commodity
//! Arcadia node and won't until DePIN datacenter operators show up.

use async_trait::async_trait;

use crate::config::ZeroCopyKind;
use crate::error::{Error, Result};
use crate::zerocopy::{Direction, Frame, ZeroCopyChannel};

pub struct GpuDirectChannel {
    pub nic_ifname: String,
    pub gpu_index:  u32,
}

impl GpuDirectChannel {
    pub fn open(nic_ifname: &str, gpu_index: u32) -> Result<Self> {
        let _ = (nic_ifname, gpu_index);
        Err(Error::Unsupported("gpudirect backend requires datacenter NIC + GPU"))
    }
}

#[async_trait]
impl ZeroCopyChannel for GpuDirectChannel {
    fn kind(&self) -> ZeroCopyKind { ZeroCopyKind::GpuDirect }
    async fn send(&self, _dir: Direction, _frame: Frame) -> Result<()> {
        Err(Error::Unsupported("gpudirect send: not implemented"))
    }
    async fn recv(&self) -> Result<(Direction, Frame)> {
        Err(Error::Unsupported("gpudirect recv: not implemented"))
    }
}
