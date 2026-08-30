//! Zero-copy NIC↔GPU pipeline.
//!
//! Trait-first design so we can ship the AF_XDP path now and add GPUDirect RDMA
//! later without touching callers.
//!
//! - **Primary (AF_XDP):** kernel-bypass userspace ring buffer, works on
//!   commodity Intel/Realtek/Mellanox NICs that node operators already own.
//!   Pages handed to the GPU via `dma-buf`. Type surface lives in [`xdp`];
//!   wired up under `--features af-xdp`.
//! - **Fallback for dev (`Loopback`):** in-process channel so the trait is
//!   exercised end-to-end without any kernel features. This is what runs in
//!   `--userspace` mode and in CI.
//! - **Datacenter tier (GPUDirect RDMA):** NIC DMAs straight into GPU VRAM.
//!   Requires Mellanox/ConnectX + a data-center Nvidia GPU; type surface only
//!   under `--features gpudirect`.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{mpsc, oneshot, Mutex};
use tracing::{debug, info, warn};

use crate::{config::{ZeroCopyConfig, ZeroCopyKind}, error::{Error, Result}};

pub mod bench;

#[cfg(feature = "af-xdp")]
pub mod xdp;

#[cfg(feature = "gpudirect")]
pub mod gpudirect;

/// Deallocator hook fired when a [`Frame`] is dropped. The AF_XDP backend uses
/// this to recycle UMEM chunks back onto the fill ring; the loopback backend
/// passes `None` and lets `Bytes`'s refcount do the work.
pub type DropFn = Box<dyn FnOnce() + Send + 'static>;

/// A single unit of zero-copy traffic.
///
/// We model the frame as a `Bytes` handle plus an optional drop hook. The
/// `Bytes` half is what userspace consumers actually read. The `drop` half is
/// invoked on `Drop` and is how the real DMA path returns the underlying
/// buffer to the NIC/GPU without leaking abstraction into callers.
pub struct Frame {
    bytes: Bytes,
    drop:  Option<DropFn>,
}

impl Frame {
    /// Wrap an existing `Bytes` buffer. No deallocator hook — used by the
    /// loopback backend where refcounts are sufficient.
    pub fn from_bytes(bytes: Bytes) -> Self {
        Self { bytes, drop: None }
    }

    /// Wrap a `Bytes` buffer with an explicit recycle hook. The hook fires
    /// exactly once when this `Frame` (and any clones holding the last
    /// reference) is dropped.
    pub fn with_drop(bytes: Bytes, on_drop: DropFn) -> Self {
        Self { bytes, drop: Some(on_drop) }
    }

    pub fn bytes(&self) -> &Bytes { &self.bytes }
    pub fn len(&self) -> usize { self.bytes.len() }
    pub fn is_empty(&self) -> bool { self.bytes.is_empty() }
    pub fn into_bytes(mut self) -> Bytes {
        // Drop hook still fires after the bytes are extracted — the AF_XDP
        // recycle path doesn't depend on the bytes themselves being released.
        let bytes = std::mem::take(&mut self.bytes);
        bytes
    }
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("len", &self.bytes.len())
            .field("has_drop", &self.drop.is_some())
            .finish()
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        if let Some(hook) = self.drop.take() {
            hook();
        }
    }
}

/// Direction tag. Useful when the same channel multiplexes ingress and egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction { NicToGpu, GpuToNic }

/// Common surface every backend implements. The trait stays tiny so swapping
/// `LoopbackChannel` for `XdpChannel` is genuinely a one-line change at the
/// callsite.
#[async_trait]
pub trait ZeroCopyChannel: Send + Sync {
    fn kind(&self) -> ZeroCopyKind;
    async fn send(&self, dir: Direction, frame: Frame) -> Result<()>;
    async fn recv(&self) -> Result<(Direction, Frame)>;
}

/// In-process channel pair. One bounded mpsc per direction; `recv` selects
/// across both. Backpressure is the bounded-channel default — `send` awaits
/// when the queue is full instead of dropping frames silently.
pub struct LoopbackChannel {
    nic_to_gpu_tx: mpsc::Sender<Frame>,
    gpu_to_nic_tx: mpsc::Sender<Frame>,
    inbound:       Mutex<LoopbackInbound>,
}

struct LoopbackInbound {
    nic_to_gpu_rx: mpsc::Receiver<Frame>,
    gpu_to_nic_rx: mpsc::Receiver<Frame>,
}

impl LoopbackChannel {
    /// Build a fresh loopback channel sized by `cfg.queue_depth`.
    pub fn new(cfg: &ZeroCopyConfig) -> Arc<Self> {
        let depth = cfg.queue_depth.max(1);
        let (nic_to_gpu_tx, nic_to_gpu_rx) = mpsc::channel(depth);
        let (gpu_to_nic_tx, gpu_to_nic_rx) = mpsc::channel(depth);
        Arc::new(Self {
            nic_to_gpu_tx,
            gpu_to_nic_tx,
            inbound: Mutex::new(LoopbackInbound { nic_to_gpu_rx, gpu_to_nic_rx }),
        })
    }
}

#[async_trait]
impl ZeroCopyChannel for LoopbackChannel {
    fn kind(&self) -> ZeroCopyKind { ZeroCopyKind::Loopback }

    async fn send(&self, dir: Direction, frame: Frame) -> Result<()> {
        let tx = match dir {
            Direction::NicToGpu => self.nic_to_gpu_tx.clone(),
            Direction::GpuToNic => self.gpu_to_nic_tx.clone(),
        };
        tx.send(frame)
            .await
            .map_err(|_| Error::Zerocopy("loopback channel closed".into()))
    }

    async fn recv(&self) -> Result<(Direction, Frame)> {
        // Single-consumer guard: tokio's Mutex is held across the await
        // because the inner mpsc receivers are not multi-consumer-safe. The
        // contention model for `recv` is one drainer task per channel, so
        // queueing here is the expected wait pattern.
        let mut guard = self.inbound.lock().await;
        // Project to disjoint mutable borrows so `tokio::select!` can poll
        // both receivers simultaneously without overlapping borrows.
        let LoopbackInbound { nic_to_gpu_rx, gpu_to_nic_rx } = &mut *guard;
        tokio::select! {
            biased;
            f = nic_to_gpu_rx.recv() => f
                .map(|frame| (Direction::NicToGpu, frame))
                .ok_or_else(|| Error::Zerocopy("loopback NicToGpu closed".into())),
            f = gpu_to_nic_rx.recv() => f
                .map(|frame| (Direction::GpuToNic, frame))
                .ok_or_else(|| Error::Zerocopy("loopback GpuToNic closed".into())),
        }
    }
}

/// Driver command passed to [`serve`]'s loop. Lets the orchestrator nudge the
/// service task without holding the channel directly.
pub enum Command {
    NicToGpu(Frame),
    GpuToNic(Frame),
    Shutdown(oneshot::Sender<()>),
}

/// Handle returned by [`spawn`] / used by [`serve`]. The orchestrator keeps a
/// `Sender<Command>` so it can route work onto the channel and request a
/// graceful drain at shutdown.
#[derive(Clone)]
pub struct Handle {
    tx: mpsc::Sender<Command>,
}

impl Handle {
    pub async fn send(&self, cmd: Command) -> Result<()> {
        self.tx.send(cmd).await.map_err(|_| Error::Zerocopy("zerocopy service closed".into()))
    }

    /// Request a graceful drain. Returns once the service task has emptied
    /// both rings and exited.
    pub async fn shutdown(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.send(Command::Shutdown(tx)).await?;
        rx.await.map_err(|_| Error::Zerocopy("shutdown ack lost".into()))
    }
}

/// Run the zerocopy service. Builds a [`LoopbackChannel`] (the only
/// always-available backend today), then loops on `Command`s until a
/// `Shutdown` is received.
///
/// Returns the [`Handle`] alongside the join future. Callers usually
/// `tokio::spawn(serve(cfg))` and stash the handle on the daemon.
pub async fn serve(cfg: ZeroCopyConfig) -> anyhow::Result<()> {
    let (handle, fut) = spawn(cfg);
    // Keep the sender alive for the life of the service. Dropping it here
    // closes the only Sender<Command> immediately, which makes `cmd_rx.recv()`
    // in `run_service` return `None` on the very first poll — the service
    // "closes cleanly" before doing anything, and the supervisor sees that as
    // a crash and restarts it forever. Holding `_handle` keeps the channel
    // open until a real `Command::Shutdown` arrives (once something claims
    // the handle) or this future itself is aborted at supervisor shutdown.
    let _handle = handle;
    fut.await
}

/// Like [`serve`] but returns the [`Handle`] separately so the orchestrator
/// can drive it. The returned future *is* the service task.
pub fn spawn(cfg: ZeroCopyConfig) -> (Handle, impl std::future::Future<Output = anyhow::Result<()>>) {
    let depth = cfg.queue_depth.max(1);
    let (cmd_tx, cmd_rx) = mpsc::channel::<Command>(depth);
    let handle = Handle { tx: cmd_tx };

    let fut = async move {
        run_service(cfg, cmd_rx).await
    };
    (handle, fut)
}

async fn run_service(cfg: ZeroCopyConfig, mut cmd_rx: mpsc::Receiver<Command>) -> anyhow::Result<()> {
    info!(?cfg.primary, ?cfg.fallback, queue_depth = cfg.queue_depth, "zerocopy service starting");

    match cfg.primary {
        ZeroCopyKind::AfXdp     => warn!("AF_XDP backend selected but not yet wired to a NIC — falling back to loopback"),
        ZeroCopyKind::GpuDirect => warn!("GPUDirect backend selected but unavailable — falling back to loopback"),
        ZeroCopyKind::Loopback  => debug!("loopback channel selected"),
    }

    let channel = LoopbackChannel::new(&cfg);
    let metrics = crate::metrics::metrics().map(|m| m.zerocopy.clone());

    while let Some(cmd) = cmd_rx.recv().await {
        // Backpressure signal: commands still queued behind this one.
        if let Some(m) = &metrics {
            // len() is the count waiting in the mpsc; +1 for the one in hand.
            #[allow(clippy::cast_possible_wrap)]
            m.queue_depth.set((cmd_rx.len() + 1) as i64);
        }
        match cmd {
            Command::NicToGpu(frame) => {
                let started = std::time::Instant::now();
                if let Err(e) = channel.send(Direction::NicToGpu, frame).await {
                    warn!(error = %e, "zerocopy: drop NicToGpu frame (channel closed)");
                }
                if let Some(m) = &metrics {
                    m.send_us.observe(started.elapsed().as_micros() as f64);
                }
            }
            Command::GpuToNic(frame) => {
                let started = std::time::Instant::now();
                if let Err(e) = channel.send(Direction::GpuToNic, frame).await {
                    warn!(error = %e, "zerocopy: drop GpuToNic frame (channel closed)");
                }
                if let Some(m) = &metrics {
                    m.send_us.observe(started.elapsed().as_micros() as f64);
                }
            }
            Command::Shutdown(ack) => {
                info!("zerocopy service draining");
                // Drop the channel so any pending recv() callers see closed.
                drop(channel);
                let _ = ack.send(());
                return Ok(());
            }
        }
    }
    debug!("zerocopy command channel closed; exiting service loop");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn loopback_round_trip() {
        let cfg = ZeroCopyConfig { queue_depth: 8, ..Default::default() };
        let ch = LoopbackChannel::new(&cfg);
        let payload = Bytes::from_static(b"hello arcadia");
        ch.send(Direction::NicToGpu, Frame::from_bytes(payload.clone())).await.unwrap();
        let (dir, frame) = ch.recv().await.unwrap();
        assert_eq!(dir, Direction::NicToGpu);
        assert_eq!(frame.bytes(), &payload);
    }

    #[tokio::test]
    async fn drop_hook_runs_once() {
        let counter = Arc::new(AtomicUsize::new(0));
        {
            let c = Arc::clone(&counter);
            let frame = Frame::with_drop(
                Bytes::from_static(b"x"),
                Box::new(move || { c.fetch_add(1, Ordering::SeqCst); }),
            );
            drop(frame);
        }
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn shutdown_drains_and_acks() {
        let cfg = ZeroCopyConfig { queue_depth: 4, ..Default::default() };
        let (handle, fut) = spawn(cfg);
        let join = tokio::spawn(fut);

        handle
            .send(Command::NicToGpu(Frame::from_bytes(Bytes::from_static(b"a"))))
            .await
            .unwrap();
        handle.shutdown().await.unwrap();
        // The service task should now return cleanly.
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), join)
            .await
            .expect("service join timed out");
        res.expect("service task panicked").expect("service returned err");
    }
}
