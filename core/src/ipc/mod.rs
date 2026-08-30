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
//! - **Phase 3**: real `VsockListener::bind` + accept loop with a bare
//!   length-prefixed echo, to prove the transport.
//! - **Phase 4 (here)**: typed framing ([`frame`]) plus a per-connection
//!   [`session::Session`] actor that speaks `Hello`/`Ping`/`Pong`/`LogChunk`/
//!   `Goodbye`. The accept loop now hands each stream to a `Session`.

use std::io;

use tracing::{info, warn};

use crate::config::IpcConfig;
use crate::error::{Error, Result};
use crate::kvm::VmRegistry;

pub mod bench;
pub mod frame;
pub mod session;

use session::Session;

#[cfg(feature = "localhost")]
use tokio_vsock::{VsockAddr, VsockListener};

/// Long-running vsock listener. Spawned by the supervisor.
///
/// `registry` is the shared [`VmRegistry`] from the KVM service; the accept
/// loop uses it to resolve an inbound guest CID to its [`crate::kvm::VmId`] so
/// each [`Session`] knows which workload it's talking to.
#[cfg(feature = "localhost")]
pub async fn serve(cfg: IpcConfig, registry: VmRegistry, userspace: bool) -> anyhow::Result<()> {
    let listener = match Listener::bind(&cfg) {
        Ok(l) => l,
        Err(e) if userspace => {
            // vhost_vsock is commonly absent on dev machines/VMs (no real guest
            // ever connects in --userspace mode). Degrade to a pending stub
            // instead of crash-looping the supervisor over a kernel feature
            // that PID-1 mode still requires but userspace dev doesn't.
            warn!(error = %e, "ipc: vsock bind failed in userspace mode; disabling vsock listener");
            let _ = &registry;
            futures::future::pending::<()>().await;
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    info!(
        host_cid = cfg.host_cid,
        port = cfg.listen_port,
        "vsock listener bound; accepting connections"
    );
    listener.run(registry).await
}

#[cfg(not(feature = "localhost"))]
pub async fn serve(cfg: IpcConfig, registry: VmRegistry, _userspace: bool) -> anyhow::Result<()> {
    let _ = &registry;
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
    ///
    /// Each connection gets a clone of the shared `registry`; the [`Session`]
    /// resolves and validates its peer CID → [`crate::kvm::VmId`] at handshake
    /// time (not here), which closes the accept-vs-launch and accept-vs-shutdown
    /// races — see [`Session`]. The accept-time lookup below is purely for a log
    /// line and carries no authority.
    pub async fn run(mut self, registry: VmRegistry) -> anyhow::Result<()> {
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
            // Advisory only — the authoritative check is at Hello.
            let known = registry.vm_for_cid(addr.cid()).is_some();
            info!(
                peer_cid = addr.cid(), peer_port = addr.port(), known,
                "vsock connection accepted"
            );
            let session = Session::new(addr.cid(), addr.port(), Some(registry.clone()));
            tokio::spawn(async move {
                if let Err(e) = session.drive(stream).await {
                    warn!(error = %e, peer_cid = addr.cid(), "vsock session closed with error");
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

#[cfg(all(test, feature = "localhost"))]
mod tests {
    use super::*;
    use frame::{Body, Frame, Goodbye, Hello, HEADER_LEN, PROTOCOL_VERSION};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Smoke test the localhost vsock path end-to-end against the real
    /// [`Session`] state machine: a client connects, sends `Hello` + `Ping`,
    /// and expects a `Pong` echoing the correlation id, then says `Goodbye`.
    ///
    /// Requires `vhost_vsock` loaded and the process able to bind on
    /// `VMADDR_CID_LOCAL`. Tagged `#[ignore]` so CI without the module is green.
    #[tokio::test]
    #[ignore]
    async fn vsock_smoke_round_trip() {
        use tokio_vsock::{VsockStream, VMADDR_CID_LOCAL};

        // High port to dodge whatever the operator may be running. Single
        // process, so the exact port only needs to be free.
        let port = 51_234;
        let cfg = IpcConfig { host_cid: VMADDR_CID_LOCAL, listen_port: port };

        let listener = Listener::bind(&cfg).expect("vhost_vsock loaded?");
        // Register the client's CID so its Hello resolves to a live VM — the
        // session refuses handshakes from CIDs not in the registry (Fix 2).
        let registry = VmRegistry::new();
        registry.insert(crate::kvm::VmRecord {
            id:        crate::kvm::VmId(1),
            vsock_cid: VMADDR_CID_LOCAL,
            child_pid: None,
        });
        let server = tokio::spawn(listener.run(registry));

        let mut client = VsockStream::connect(VsockAddr::new(VMADDR_CID_LOCAL, port))
            .await
            .expect("client connect");

        // Handshake, then a correlated Ping.
        let hello = Frame::new(
            0,
            Body::Hello(Hello { protocol: PROTOCOL_VERSION, agent: "smoke".into() }),
        );
        client.write_all(&hello.encode().unwrap()).await.unwrap();
        let ping = Frame::new(77, Body::Ping);
        client.write_all(&ping.encode().unwrap()).await.unwrap();
        client.flush().await.unwrap();

        // Expect exactly one Pong with corr_id 77.
        let mut hdr = [0u8; HEADER_LEN];
        client.read_exact(&mut hdr).await.unwrap();
        let body_len = Frame::body_len_from_header(&hdr).unwrap() as usize;
        let mut body = vec![0u8; body_len];
        client.read_exact(&mut body).await.unwrap();
        let pong = Frame::decode(&hdr, &body).unwrap();
        assert_eq!(pong.corr_id, 77);
        assert_eq!(pong.body, Body::Pong);

        // Clean teardown.
        let bye = Frame::new(0, Body::Goodbye(Goodbye { reason: "smoke done".into() }));
        client.write_all(&bye.encode().unwrap()).await.unwrap();
        client.flush().await.unwrap();
        drop(client);
        server.abort();
    }
}
