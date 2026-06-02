//! Host↔guest IPC over vsock.
//!
//! Chosen over virtio-net + TCP because vsock has no IP stack, so Month-3's
//! "no egress" lockdown is structurally enforced — the channel can't reach a
//! network at all. AWS Nitro Enclaves use the same pattern.
//!
//! On the host we listen on `(host_cid, listen_port)`; each guest connects out
//! with its assigned CID. The connection multiplexes orchestrator RPC, log
//! shipping, and the zero-copy completion notifications.
//!
//! ## Phase split
//!
//! - **Phase 3 (here)**: real `VsockListener::bind` + accept loop. The
//!   per-connection handler reads length-prefixed frames and echoes them back
//!   so transport correctness can be verified without a real protocol.
//! - **Phase 4**: typed framing (`ipc::frame`) and per-session state machine.

use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, info, warn};

use crate::config::IpcConfig;
use crate::error::{Error, Result};

pub mod bench;

#[cfg(feature = "localhost")]
use tokio_vsock::{VsockAddr, VsockListener, VsockStream};

/// Maximum echo payload (Phase-3 transport sanity). Real protocol frames in
/// Phase 4 carry their own length limits; this cap exists so a misbehaving
/// guest can't push the listener into an unbounded allocation.
const MAX_FRAME_BYTES: u32 = 64 * 1024;

/// Long-running vsock listener. Spawned by the supervisor.
#[cfg(feature = "localhost")]
pub async fn serve(cfg: IpcConfig) -> anyhow::Result<()> {
    let listener = Listener::bind(&cfg)?;
    info!(
        host_cid = cfg.host_cid,
        port = cfg.listen_port,
        "vsock listener bound; accepting connections"
    );
    listener.run().await
}

#[cfg(not(feature = "localhost"))]
pub async fn serve(cfg: IpcConfig) -> anyhow::Result<()> {
    warn!(
        host_cid = cfg.host_cid,
        port = cfg.listen_port,
        "ipc service stub: build with --features localhost to enable vsock"
    );
    futures::future::pending::<()>().await;
    Ok(())
}

/// vsock listener wrapper. Holds the `VsockListener` and exposes a `.run()`
/// future the supervisor can drive on a dedicated task.
#[cfg(feature = "localhost")]
pub struct Listener {
    inner: VsockListener,
}

#[cfg(feature = "localhost")]
impl Listener {
    /// Bind the host-side vsock listener.
    ///
    /// Returns [`Error::Ipc`] when the kernel rejects the bind — the most
    /// common cause is `vhost_vsock` not being loaded, so we tag the error
    /// message with a hint operators can paste straight into `modprobe`.
    pub fn bind(cfg: &IpcConfig) -> Result<Self> {
        let addr = VsockAddr::new(cfg.host_cid, cfg.listen_port);
        match VsockListener::bind(addr) {
            Ok(inner) => Ok(Self { inner }),
            Err(e) => Err(map_bind_error(e, cfg)),
        }
    }

    /// Accept connections forever. Per-connection handlers run on dedicated
    /// tokio tasks so a slow guest can't head-of-line block other guests.
    pub async fn run(mut self) -> anyhow::Result<()> {
        loop {
            let (stream, addr) = match self.inner.accept().await {
                Ok(p) => p,
                Err(e) => {
                    // accept() typically only errors out for transient kernel
                    // resource limits — log and keep looping rather than
                    // taking PID 1 down.
                    warn!(error = %e, "vsock accept failed; continuing");
                    continue;
                }
            };
            info!(peer_cid = addr.cid(), peer_port = addr.port(), "vsock connection accepted");
            tokio::spawn(async move {
                if let Err(e) = handle_connection(stream, addr).await {
                    warn!(error = %e, peer_cid = addr.cid(), "vsock connection closed with error");
                }
            });
        }
    }
}

#[cfg(feature = "localhost")]
fn map_bind_error(e: io::Error, cfg: &IpcConfig) -> Error {
    match e.kind() {
        // ENODEV — the vhost_vsock module isn't loaded. The kernel returns
        // ENODEV via the AF_VSOCK probe. ENOENT shows up on stripped builds.
        io::ErrorKind::NotFound | io::ErrorKind::Unsupported => Error::Ipc(format!(
            "vsock bind failed ({e}); is vhost_vsock loaded? try `sudo modprobe vhost_vsock`"
        )),
        _ => Error::Ipc(format!(
            "vsock bind on cid={} port={} failed: {e}",
            cfg.host_cid, cfg.listen_port
        )),
    }
}

/// Per-connection handler. Phase-3 protocol: read a u32 little-endian length,
/// then `length` bytes; echo both back. Drives the connection until the peer
/// hangs up.
#[cfg(feature = "localhost")]
async fn handle_connection(mut stream: VsockStream, addr: VsockAddr) -> Result<()> {
    let mut header = [0u8; 4];
    loop {
        match stream.read_exact(&mut header).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                debug!(peer_cid = addr.cid(), "vsock peer closed");
                return Ok(());
            }
            Err(e) => return Err(Error::Ipc(format!("read header: {e}"))),
        }
        let len = u32::from_le_bytes(header);
        if len > MAX_FRAME_BYTES {
            return Err(Error::Ipc(format!(
                "frame length {len} exceeds {MAX_FRAME_BYTES}; dropping connection"
            )));
        }
        let mut body = vec![0u8; len as usize];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| Error::Ipc(format!("read body: {e}")))?;
        // Echo header + body unchanged. Phase 4 swaps this for the
        // `ipc::session::Session` state machine.
        stream
            .write_all(&header)
            .await
            .map_err(|e| Error::Ipc(format!("write header: {e}")))?;
        stream
            .write_all(&body)
            .await
            .map_err(|e| Error::Ipc(format!("write body: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| Error::Ipc(format!("flush: {e}")))?;
    }
}

#[cfg(all(test, feature = "localhost"))]
mod tests {
    use super::*;

    /// Smoke test the localhost vsock RTT. Requires `vhost_vsock` loaded and
    /// the test process able to bind on `VMADDR_CID_LOCAL`. Tagged `#[ignore]`
    /// so CI runners without the module don't fail.
    #[tokio::test]
    #[ignore]
    async fn vsock_smoke_round_trip() {
        use tokio_vsock::{VsockStream, VMADDR_CID_LOCAL};

        // Use a high port to avoid collisions with whatever the operator may
        // have running on the dev box. The test is single-process so the
        // exact port doesn't matter as long as it's free.
        let port = 51_234;
        let cfg = IpcConfig { host_cid: VMADDR_CID_LOCAL, listen_port: port };

        let listener = Listener::bind(&cfg).expect("vhost_vsock loaded?");
        let server = tokio::spawn(listener.run());

        let mut client = VsockStream::connect(VsockAddr::new(VMADDR_CID_LOCAL, port))
            .await
            .expect("client connect");

        let payload = b"phase3-hello";
        let len = (payload.len() as u32).to_le_bytes();
        client.write_all(&len).await.unwrap();
        client.write_all(payload).await.unwrap();
        client.flush().await.unwrap();

        let mut hdr = [0u8; 4];
        client.read_exact(&mut hdr).await.unwrap();
        let mut body = vec![0u8; u32::from_le_bytes(hdr) as usize];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, payload);

        // Drop the client to close the connection, then abort the server.
        drop(client);
        server.abort();
    }
}
