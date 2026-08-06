//! Per-connection vsock session actor (Phase 4).
//!
//! Phase 3's `handle_connection` was a bare length-prefixed echo. This module
//! replaces it with a state machine that speaks the [`crate::ipc::frame`]
//! protocol: one [`Session`] runs per accepted connection, on its own task.
//!
//! ## Shape
//!
//! A session splits its stream into a read half and a write half:
//!
//! - The **reader** decodes frames and dispatches them. `Ping` → `Pong`,
//!   `LogChunk` → forwarded to `tracing`, `Goodbye` → clean close. The first
//!   frame must be a `Hello`; anything else is a protocol error.
//! - The **writer** drains an outbound [`tokio::sync::mpsc`] queue. Handing
//!   other tasks an [`Outbound`] sender is how the orchestrator will push
//!   unsolicited frames (RPC requests, zero-copy completions) once those land;
//!   today only the reader's own `Pong` replies use it.
//!
//! Splitting reader/writer means a slow guest that stops reading can't wedge
//! the reader — the writer blocks on its own task while the reader keeps
//! draining the socket up to the queue bound.
//!
//! ## Transport-agnostic core
//!
//! [`Session::drive`] is generic over `AsyncRead + AsyncWrite`, so the unit
//! tests exercise the full state machine over an in-memory
//! [`tokio::io::duplex`] pipe without needing `vhost_vsock`. The vsock listener
//! in [`crate::ipc`] just hands it a real `VsockStream`.

use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use super::frame::{Body, Frame, Goodbye, HEADER_LEN, PROTOCOL_VERSION};
use crate::error::{Error, Result};
use crate::kvm::{VmId, VmRegistry};

/// Bound on the outbound frame queue. Small on purpose: the outbound path is
/// control-plane (Pongs, RPC), not the bulk data path, so a shallow queue keeps
/// latency low and surfaces a stuck writer fast.
const OUTBOUND_QUEUE: usize = 64;

/// Handle other tasks use to push frames toward the guest. Cloneable; dropping
/// every clone signals the writer to finish draining and exit.
#[derive(Clone)]
pub struct Outbound(mpsc::Sender<Frame>);

impl Outbound {
    /// Queue a frame for transmission. Returns [`Error::Ipc`] if the session's
    /// writer has already shut down (the receiver was dropped).
    ///
    /// # Errors
    /// [`Error::Ipc`] when the session writer half is gone.
    pub async fn send(&self, frame: Frame) -> Result<()> {
        self.0
            .send(frame)
            .await
            .map_err(|_| Error::Ipc("session outbound closed".into()))
    }
}

/// Per-connection state. `peer_cid` identifies the guest; `last_seen` powers
/// idle-timeout enforcement once the supervisor wires a reaper to it.
pub struct Session {
    peer_cid:  u32,
    peer_port: u32,
    /// Shared VM table, used to resolve `peer_cid` → [`VmId`] **at handshake
    /// time** rather than at accept. Resolving late closes the accept-vs-launch
    /// and accept-vs-shutdown races: by the time a guest sends `Hello` its
    /// launch has registered it, and a guest whose VM was torn down mid-connect
    /// no longer resolves — so we can refuse it (see [`Session::dispatch`]).
    /// `None` in tests that drive the state machine without a registry.
    registry:  Option<VmRegistry>,
    /// The VM this connection belongs to, filled in when `Hello` is processed by
    /// looking `peer_cid` up in `registry`. Read by log/leak attribution.
    vm:        Option<VmId>,
    /// Wall-clock of the last frame received. Read by the (future) idle reaper.
    last_seen: Instant,
    /// Set once a valid `Hello` has been processed. Guards against a guest
    /// sending data frames before the handshake.
    greeted:   bool,
}

impl Session {
    /// Create a session for a freshly accepted connection. `registry` is the
    /// shared VM table the session uses to resolve (and validate) its peer CID
    /// at handshake time; pass `None` in unit tests that exercise the protocol
    /// state machine in isolation.
    #[must_use]
    pub fn new(peer_cid: u32, peer_port: u32, registry: Option<VmRegistry>) -> Self {
        Self { peer_cid, peer_port, registry, vm: None, last_seen: idle_epoch(), greeted: false }
    }

    /// The VM this session resolved to at handshake, if any.
    #[must_use]
    pub const fn vm(&self) -> Option<VmId> { self.vm }

    /// How long since the last frame arrived. Used by the idle reaper.
    #[must_use]
    pub fn idle_for(&self) -> Duration { self.last_seen.elapsed() }

    /// Drive the connection to completion over the given stream.
    ///
    /// Spawns a writer task that drains the outbound queue, then runs the read
    /// loop inline. Returns `Ok(())` on a clean peer close (EOF or `Goodbye`),
    /// or [`Error::Ipc`] on a protocol/transport error.
    ///
    /// # Errors
    /// [`Error::Ipc`] on a malformed frame, a pre-`Hello` data frame, or a
    /// transport read/write failure.
    pub async fn drive<S>(mut self, stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        // Count this session as active for the lifetime of `drive`. The gauge is
        // decremented on every return path via the drop guard below.
        let _active = crate::metrics::metrics().map(|m| {
            m.ipc.active_sessions.inc();
            ActiveSessionGuard(m.ipc.active_sessions.clone())
        });

        let (mut read_half, mut write_half) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Frame>(OUTBOUND_QUEUE);
        let outbound = Outbound(tx);

        // Writer task: serialize each queued frame and flush. Exits when every
        // `Outbound` clone is dropped (the reader drops its clone on return).
        let writer = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                let bytes = match frame.encode() {
                    Ok(b) => b,
                    Err(e) => {
                        // Encoding our own outbound frame should never fail; if
                        // it does, log and skip rather than kill the session.
                        warn!(error = %e, "session: dropping un-encodable outbound frame");
                        continue;
                    }
                };
                if let Err(e) = write_half.write_all(&bytes).await {
                    warn!(error = %e, "session: outbound write failed; writer exiting");
                    return;
                }
                if let Err(e) = write_half.flush().await {
                    warn!(error = %e, "session: outbound flush failed; writer exiting");
                    return;
                }
            }
        });

        let result = self.read_loop(&mut read_half, &outbound).await;

        // Drop our outbound handle so the writer sees the channel close and
        // drains the last queued frame before we join it.
        drop(outbound);
        let _ = writer.await;
        result
    }

    /// Read + dispatch frames until EOF, `Goodbye`, or an error.
    async fn read_loop<R>(&mut self, read: &mut R, out: &Outbound) -> Result<()>
    where
        R: AsyncRead + Unpin,
    {
        let mut header = [0u8; HEADER_LEN];
        loop {
            match read.read_exact(&mut header).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    debug!(peer_cid = self.peer_cid, "session: peer closed");
                    return Ok(());
                }
                Err(e) => return Err(Error::Ipc(format!("read header: {e}"))),
            }

            // Learn the body length from the header (validates version + cap),
            // then pull exactly that many bytes before decoding.
            let body_len = Frame::body_len_from_header(&header)? as usize;
            let mut body = vec![0u8; body_len];
            read.read_exact(&mut body)
                .await
                .map_err(|e| Error::Ipc(format!("read body: {e}")))?;

            let frame = Frame::decode(&header, &body)?;
            self.last_seen = idle_epoch();

            // Time the handling of this frame (decode→reply). For a Ping this is
            // the host-side request→Pong turnaround the guest would measure as RTT.
            let started = Instant::now();
            let ended = self.dispatch(frame, out).await?;
            if let Some(m) = crate::metrics::metrics() {
                #[allow(clippy::cast_precision_loss)]
                m.ipc.request_us.observe(started.elapsed().as_micros() as f64);
            }
            if ended {
                // dispatch signalled a clean end (Goodbye).
                return Ok(());
            }
        }
    }

    /// Handle one decoded frame. Returns `Ok(true)` when the session should end
    /// cleanly (a `Goodbye`), `Ok(false)` to keep going.
    async fn dispatch(&mut self, frame: Frame, out: &Outbound) -> Result<bool> {
        match frame.body {
            Body::Hello(hello) => {
                if self.greeted {
                    return Err(Error::Ipc("duplicate Hello on established session".into()));
                }
                if hello.protocol != PROTOCOL_VERSION {
                    return Err(Error::Ipc(format!(
                        "guest speaks protocol {}, host speaks {PROTOCOL_VERSION}",
                        hello.protocol
                    )));
                }

                // Resolve — and validate — the peer against the live VM table at
                // handshake time. When a registry is present, a CID that doesn't
                // map to a registered VM means either an unexpected peer or a
                // guest whose VM was torn down while it was connecting; either
                // way it isn't a workload we should serve, so refuse the
                // handshake. Tests without a registry skip this check.
                if let Some(registry) = &self.registry {
                    match registry.vm_for_cid(self.peer_cid) {
                        Some(id) => self.vm = Some(id),
                        None => {
                            return Err(Error::Ipc(format!(
                                "Hello from cid {} maps to no live VM; refusing session",
                                self.peer_cid
                            )));
                        }
                    }
                }

                self.greeted = true;
                info!(
                    peer_cid = self.peer_cid,
                    peer_port = self.peer_port,
                    vm = self.vm.map(|v| v.0),
                    agent = %hello.agent,
                    "session: guest handshake complete"
                );
                Ok(false)
            }
            other if !self.greeted => Err(Error::Ipc(format!(
                "guest sent {other:?} before Hello handshake"
            ))),
            Body::Ping => {
                // Echo the correlation id so the guest can pair the reply.
                out.send(Frame::new(frame.corr_id, Body::Pong)).await?;
                Ok(false)
            }
            Body::Pong => {
                // Unsolicited Pong (guest replying to a host Ping we don't send
                // yet). Log and ignore rather than error — forward-compatible.
                debug!(peer_cid = self.peer_cid, corr_id = frame.corr_id, "session: pong");
                Ok(false)
            }
            Body::LogChunk(chunk) => {
                // Forward guest logs into the host tracing pipeline. Real log
                // routing (per-workload files) lands with the audit wiring.
                info!(
                    peer_cid = self.peer_cid,
                    seq = chunk.seq,
                    last = chunk.last,
                    "guest-log: {}",
                    chunk.data.trim_end()
                );
                Ok(false)
            }
            Body::Goodbye(Goodbye { reason }) => {
                info!(peer_cid = self.peer_cid, %reason, "session: guest goodbye");
                Ok(true)
            }
        }
    }
}

/// `Instant::now()` is banned inside workflow scripts but fine here — this is a
/// tiny indirection so the field's intent (an idle-clock epoch) reads clearly
/// and so tests can reason about it.
fn idle_epoch() -> Instant { Instant::now() }

/// RAII guard that decrements the active-sessions gauge when a session's
/// `drive` returns, on every path (clean close, error, or drop). Holds a clone
/// of the gauge so it's independent of the global metrics handle's lifetime.
struct ActiveSessionGuard(prometheus_client::metrics::gauge::Gauge);

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) { self.0.dec(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::frame::{Hello, LogChunk};

    /// Encode a sequence of client→server frames into a byte buffer the test
    /// feeds to the session's read half.
    fn client_stream(frames: &[Frame]) -> Vec<u8> {
        let mut buf = Vec::new();
        for f in frames {
            buf.extend_from_slice(&f.encode().unwrap());
        }
        buf
    }

    /// Run a session against a scripted client byte stream and return whatever
    /// the server wrote back, plus the `drive()` result.
    async fn run_session(client_bytes: Vec<u8>) -> (Result<()>, Vec<u8>) {
        // duplex gives us a bidirectional in-memory pipe. `server_side` is what
        // the Session drives; we write the client script into `client_side` and
        // read the server's replies back out of it.
        let (server_side, mut client_side) = tokio::io::duplex(64 * 1024);

        // Attribute the scripted peer (cid 7) to a VM via a real registry so the
        // session's Hello-time resolve/validate path runs alongside the protocol
        // state machine.
        let registry = VmRegistry::new();
        registry.insert(crate::kvm::VmRecord { id: VmId(7), vsock_cid: 7, child_pid: None });
        let session = Session::new(7, 1024, Some(registry));
        let drive = tokio::spawn(session.drive(server_side));

        // Feed the scripted client bytes, then signal EOF by dropping the write
        // half. duplex only closes on full drop, so we read replies first.
        client_side.write_all(&client_bytes).await.unwrap();
        client_side.flush().await.unwrap();

        // Read whatever the server sent back until it closes its side. The
        // session closes when it hits EOF (client_side dropped) or a Goodbye.
        let mut replies = Vec::new();
        // Drop the client write side so the server sees EOF once it has drained
        // our script; then read the accumulated replies.
        client_side.shutdown().await.unwrap();
        let _ = client_side.read_to_end(&mut replies).await;

        let result = drive.await.unwrap();
        (result, replies)
    }

    #[tokio::test]
    async fn hello_then_ping_gets_pong() {
        let script = client_stream(&[
            Frame::new(0, Body::Hello(Hello { protocol: PROTOCOL_VERSION, agent: "t".into() })),
            Frame::new(99, Body::Ping),
        ]);
        let (result, replies) = run_session(script).await;
        result.expect("clean close");

        // The one reply should be a Pong echoing corr_id 99.
        let (hdr, body) = replies.split_at(HEADER_LEN);
        let frame = Frame::decode(hdr, body).unwrap();
        assert_eq!(frame.corr_id, 99);
        assert_eq!(frame.body, Body::Pong);
    }

    #[tokio::test]
    async fn data_before_hello_is_rejected() {
        let script = client_stream(&[Frame::new(1, Body::Ping)]);
        let (result, _replies) = run_session(script).await;
        let err = result.unwrap_err();
        assert!(matches!(err, Error::Ipc(m) if m.contains("before Hello")));
    }

    #[tokio::test]
    async fn goodbye_closes_cleanly() {
        let script = client_stream(&[
            Frame::new(0, Body::Hello(Hello { protocol: PROTOCOL_VERSION, agent: "t".into() })),
            Frame::new(0, Body::Goodbye(Goodbye { reason: "done".into() })),
            // A frame after Goodbye must never be processed.
            Frame::new(0, Body::Ping),
        ]);
        let (result, replies) = run_session(script).await;
        result.expect("clean close");
        // No Pong — the session stopped at Goodbye before the trailing Ping.
        assert!(replies.is_empty(), "no reply expected after goodbye");
    }

    #[tokio::test]
    async fn log_chunk_is_accepted_after_hello() {
        let script = client_stream(&[
            Frame::new(0, Body::Hello(Hello { protocol: PROTOCOL_VERSION, agent: "t".into() })),
            Frame::new(0, Body::LogChunk(LogChunk { seq: 1, data: "boot ok".into(), last: true })),
        ]);
        let (result, replies) = run_session(script).await;
        result.expect("clean close");
        assert!(replies.is_empty(), "log chunks are not acked");
    }

    /// A registry-backed session whose CID isn't in the table must refuse the
    /// handshake — this is the accept-vs-shutdown / unregistered-peer guard.
    #[tokio::test]
    async fn hello_from_unregistered_cid_is_refused() {
        let (server_side, mut client_side) = tokio::io::duplex(64 * 1024);
        // Registry is empty, so cid 7 resolves to nothing.
        let session = Session::new(7, 1024, Some(VmRegistry::new()));
        let drive = tokio::spawn(session.drive(server_side));

        let hello = Frame::new(
            0,
            Body::Hello(Hello { protocol: PROTOCOL_VERSION, agent: "t".into() }),
        );
        client_side.write_all(&hello.encode().unwrap()).await.unwrap();
        client_side.flush().await.unwrap();
        client_side.shutdown().await.unwrap();

        let err = drive.await.unwrap().unwrap_err();
        assert!(
            matches!(err, Error::Ipc(ref m) if m.contains("no live VM")),
            "unregistered CID should be refused at Hello: {err:?}"
        );
    }

    /// With no registry (the pure protocol-test path), the session serves the
    /// handshake without attribution — `vm()` stays `None`.
    #[tokio::test]
    async fn no_registry_serves_without_attribution() {
        let script = client_stream(&[
            Frame::new(0, Body::Hello(Hello { protocol: PROTOCOL_VERSION, agent: "t".into() })),
            Frame::new(5, Body::Ping),
        ]);
        let (server_side, mut client_side) = tokio::io::duplex(64 * 1024);
        let session = Session::new(7, 1024, None);
        assert_eq!(session.vm(), None);
        let drive = tokio::spawn(session.drive(server_side));
        client_side.write_all(&script).await.unwrap();
        client_side.flush().await.unwrap();
        client_side.shutdown().await.unwrap();
        let mut replies = Vec::new();
        let _ = client_side.read_to_end(&mut replies).await;
        drive.await.unwrap().expect("clean close");
        // Ping still answered — no-registry means "skip attribution", not "reject".
        assert!(!replies.is_empty(), "ping should still get a pong");
    }

    #[tokio::test]
    async fn wrong_protocol_hello_is_rejected() {
        let script = client_stream(&[Frame::new(
            0,
            Body::Hello(Hello { protocol: PROTOCOL_VERSION + 1, agent: "t".into() }),
        )]);
        // The header version byte is always the host's (encode() writes
        // PROTOCOL_VERSION), so this passes decode and is caught by dispatch's
        // body-level protocol check.
        let (result, _replies) = run_session(script).await;
        let err = result.unwrap_err();
        assert!(matches!(err, Error::Ipc(m) if m.contains("guest speaks protocol")));
    }
}
