//! Process supervision loop.
//!
//! Responsibilities:
//! - Reap zombies (SIGCHLD → waitpid(-1)).
//! - Forward shutdown signals (SIGTERM, SIGINT) to managed children.
//! - Run the KVM lifecycle loop and the vsock IPC listener.
//! - Re-spawn the orchestrator-internal services on failure with bounded backoff.
//! - Expose the UDS Bridge for Web3 Orchestrator ingress payloads.

use std::time::{Duration, Instant};

use tokio::task::JoinHandle;
use tokio::{select, signal::unix::SignalKind, signal::unix::signal, time::sleep};
use tracing::{error, info, instrument, warn};

use crate::{audit::AuditLogger, config::DaemonConfig, error::Result, sandbox};

/// How long the supervisor waits for the KVM service to drain (shut down every
/// live guest) on shutdown before giving up and aborting. Generous enough for a
/// handful of `vm.shutdown` API round-trips, short enough that a wedged guest
/// can't stall PID-1 teardown indefinitely.
const KVM_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// First backoff delay after a service crash; each subsequent restart doubles
/// it up to [`BACKOFF_MAX`].
const BACKOFF_MIN: Duration = Duration::from_millis(100);
/// Ceiling on the restart backoff so a persistently-flapping service is retried
/// at a steady (not runaway-slow) cadence.
const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// Sliding window over which restarts are counted toward the crash-loop ceiling.
const CRASH_WINDOW: Duration = Duration::from_secs(60);
/// Restarts allowed within [`CRASH_WINDOW`] before the supervisor declares a
/// crash loop and gives up. In PID-1 mode "gives up" means a fatal error that
/// `main` turns into a fail-closed reboot; in userspace it's a clean exit.
const MAX_RESTARTS_PER_WINDOW: u32 = 5;

/// Which core service a join handle belongs to. Drives the restart strategy —
/// KVM is special because its handle owns the shared [`crate::kvm::VmRegistry`]
/// that IPC reads, so restarting KVM also restarts IPC (see [`Supervisor::run`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Service {
    Kvm,
    Ipc,
    Zerocopy,
}

impl Service {
    const fn name(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::Ipc => "ipc",
            Self::Zerocopy => "zerocopy",
        }
    }
}

/// Exponential-backoff-with-crash-ceiling tracker for one restart decision.
/// Kept tiny + pure so the timing math is unit-testable without spawning tasks.
struct Backoff {
    /// Timestamps of recent restarts, pruned to [`CRASH_WINDOW`].
    recent: Vec<Instant>,
    /// Current delay; doubles each consecutive restart, capped at [`BACKOFF_MAX`].
    delay:  Duration,
}

impl Backoff {
    fn new() -> Self {
        Self { recent: Vec::new(), delay: BACKOFF_MIN }
    }

    /// Record a restart at `now`, prune the window, and return the delay to wait
    /// before respawning — or `None` if the crash-loop ceiling has been hit.
    fn on_restart(&mut self, now: Instant) -> Option<Duration> {
        self.recent.retain(|t| now.duration_since(*t) < CRASH_WINDOW);
        self.recent.push(now);
        if self.recent.len() > MAX_RESTARTS_PER_WINDOW as usize {
            return None;
        }
        let wait = self.delay;
        self.delay = (self.delay * 2).min(BACKOFF_MAX);
        Some(wait)
    }
}

pub struct Supervisor {
    // Held for future use: backoff state, child registry, etc.
}

impl Supervisor {
    pub fn new(_cfg: &DaemonConfig) -> Result<Self> { Ok(Self {}) }

    /// `sandbox` and `audit` are owned by the [`crate::Daemon`] and threaded
    /// into the KVM service so every MicroVM launch goes through the same
    /// host-side isolation manager. The IPC and zero-copy services don't
    /// spawn child processes themselves so they only need a clone of the
    /// audit handle (for vsock auth / leak events) — see their `serve` fns.
        #[instrument(skip_all)]
    pub async fn run(
        self,
        cfg: DaemonConfig,
        sandbox: sandbox::Manager,
        _audit: AuditLogger,
        userspace: bool,
    ) -> anyhow::Result<()> {
        info!("supervisor: starting service tasks");

        // Build the KVM service first: its handle carries the shared VM registry
        // that the IPC listener needs to correlate inbound guest CIDs back to a
        // VmId. Constructing before spawning lets us hand that registry to IPC
        // up front — closing the "connection has no VM identity" gap.
        //
        // `sandbox` is cloned into a builder closure so a KVM restart can
        // reconstruct the service (and its registry) from scratch.
        let sandbox_for_kvm = sandbox.clone();
        let kvm_cfg = cfg.kvm.clone();
        let spawn_kvm = move || {
            let (handle, service) = crate::kvm::service(kvm_cfg.clone(), sandbox_for_kvm.clone());
            (handle, tokio::spawn(service.run()))
        };
       let ipc_cfg = cfg.ipc.clone();
// IPC depends on the live registry, so its builder takes one.
let spawn_ipc = move |registry: crate::kvm::VmRegistry| {
    tokio::spawn(crate::ipc::serve(ipc_cfg.clone(), registry, userspace))
};
        let zc_cfg = cfg.zerocopy.clone();
        let spawn_zerocopy = move || tokio::spawn(crate::zerocopy::serve(zc_cfg.clone()));

        let (kvm_handle, mut kvm) = spawn_kvm();
        let vm_registry = kvm_handle.registry();
        let mut ipc     = spawn_ipc(vm_registry);
        let mut zerocp  = spawn_zerocopy();

        // Localhost-only Prometheus scrape endpoint. Not a "core" service (its
        // death doesn't warrant a reboot), so it's spawned detached and simply
        // logged if the bind fails — the daemon runs fine without observability.
        let metrics_task = if cfg.metrics.enabled {
            let port = cfg.metrics.port;
            Some(tokio::spawn(async move {
                if let Err(e) = crate::metrics::exposer::serve(port).await {
                    warn!(port, error = %e, "metrics exposer stopped");
                }
            }))
        } else {
            info!("metrics exposer disabled by config");
            None
        };

        // The handle is the launch entry point for the (future) settlement
        // layer. Held for the supervisor's lifetime so the channel stays open;
        // dropping it is what tells the service loop to drain and exit. Kept in
        // a binding we explicitly drop at shutdown (see below) rather than a
        // throwaway `_` so the drop is a deliberate, ordered step.
        let mut kvm_handle_opt = Some(kvm_handle);

               // --- INJECT THE ORCHESTRATOR BRIDGE HERE ---
        let uds_kvm_handle = kvm_handle_opt.as_ref().unwrap().clone();
        let sockets_dir = crate::config::runtime_dir(userspace).join("sockets");
        let orchestrator_bridge = tokio::spawn(async move {
            use tokio::net::UnixListener;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            if let Err(e) = tokio::fs::create_dir_all(&sockets_dir).await {
                error!(path = %sockets_dir.display(), error = %e, "failed to create sockets dir");
                return;
            }
            let sock_path = sockets_dir.join("orchestrator.sock");
            let _ = tokio::fs::remove_file(&sock_path).await; // Clean up old sockets

            let listener = match UnixListener::bind(&sock_path) {
                Ok(l) => l,
                Err(e) => {
                    error!(path = %sock_path.display(), error = %e, "failed to bind orchestrator socket");
                    return;
                }
            };

            info!("orchestrator bridge listening on {}", sock_path.display());

            while let Ok((mut stream, _)) = listener.accept().await {
                let handle = uds_kvm_handle.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0; 4096];
                    if let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 { return; }
                        
                        // Parse the incoming job from the Web3 Orchestrator
                        match serde_json::from_slice::<crate::kvm::VmSpec>(&buf[..n]) {
                            Ok(spec) => {
                                info!(vm = spec.id.0, "Received Web3 job payload. Handing to KVM.");
                                match handle.launch(spec).await {
                                    Ok(id) => {
                                        let _ = stream.write_all(format!("{{\"status\":\"success\",\"vm_id\":{}}}\n", id.0).as_bytes()).await;
                                    }
                                    Err(e) => {
                                        let _ = stream.write_all(format!("{{\"status\":\"error\",\"reason\":\"{}\"}}\n", e).as_bytes()).await;
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("Failed to parse Web3 job: {}", e);
                            }
                        }
                    }
                });
            }
        });
        // -------------------------------------------

        // Per-service backoff/crash-loop trackers.
        let mut kvm_backoff = Backoff::new();
        let mut ipc_backoff = Backoff::new();
        let mut zc_backoff  = Backoff::new();

        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigint  = signal(SignalKind::interrupt())?;
        let mut sigchld = signal(SignalKind::child())?;

        loop {
            select! {
                _ = sigterm.recv() => { info!("SIGTERM received"); break; }
                _ = sigint.recv()  => { info!("SIGINT received");  break; }
                _ = sigchld.recv() => { reap_zombies(); }
                svc = wait_first(&kvm, &ipc, &zerocp) => {
                    // A core service task exited unexpectedly (we only reach here
                    // outside the shutdown path). Restart it with bounded backoff;
                    // if it crash-loops past the ceiling, give up — PID-1 mode
                    // turns that into a fail-closed reboot via `main`.
                    let (backoff, tracker_name) = match svc {
                        Service::Kvm => (&mut kvm_backoff, "kvm"),
                        Service::Ipc => (&mut ipc_backoff, "ipc"),
                        Service::Zerocopy => (&mut zc_backoff, "zerocopy"),
                    };
                    let Some(wait) = backoff.on_restart(Instant::now()) else {
                        error!(
                            service = tracker_name,
                            window = ?CRASH_WINDOW,
                            max = MAX_RESTARTS_PER_WINDOW,
                            "service crash-looped past the ceiling; supervisor giving up",
                        );
                        return Err(anyhow::anyhow!(
                            "core service {tracker_name} crash-looped ({MAX_RESTARTS_PER_WINDOW} restarts in {CRASH_WINDOW:?})"
                        ));
                    };
                    warn!(service = svc.name(), ?wait, "core service exited; restarting after backoff");
                    sleep(wait).await;

                    match svc {
                        Service::Kvm => {
                            // KVM owns the shared registry IPC reads, so a KVM
                            // restart mints a fresh registry and IPC must be
                            // restarted against it. Drop the dead handle, rebuild
                            // the service, re-hand the new registry to a fresh IPC.
                            drop(kvm_handle_opt.take());
                            let (new_handle, new_kvm) = spawn_kvm();
                            let new_registry = new_handle.registry();
                            kvm = new_kvm;
                            kvm_handle_opt = Some(new_handle);
                            ipc.abort();
                            ipc = spawn_ipc(new_registry);
                            info!("kvm + ipc restarted (registry re-shared)");
                        }
                        Service::Ipc => {
                            // IPC alone died; re-share the still-live registry.
                            let registry = kvm_handle_opt
                                .as_ref()
                                .expect("kvm_handle live outside shutdown")
                                .registry();
                            ipc = spawn_ipc(registry);
                            info!("ipc restarted");
                        }
                        Service::Zerocopy => {
                            zerocp = spawn_zerocopy();
                            info!("zerocopy restarted");
                        }
                    }
                }
            }
        }

        info!("supervisor: shutdown requested, draining tasks");

        // Graceful KVM teardown: dropping the last handle closes the request
        // channel, so the service loop falls out of `recv()` and runs its
        // `drain()` — shutting every live guest down cleanly. We await that
        // (unlike ipc/zerocopy, which own no teardown), but bound the wait: a
        // wedged guest must not hang PID 1 forever, so on timeout we abort and
        // move on. `.take()` guarantees the drop happens before the await.
        drop(kvm_handle_opt.take());
        match tokio::time::timeout(KVM_DRAIN_TIMEOUT, kvm).await {
            Ok(Ok(Ok(()))) => info!("supervisor: kvm service drained cleanly"),
            Ok(Ok(Err(e))) => warn!(error = %e, "supervisor: kvm service exited with error"),
            Ok(Err(e))     => warn!(error = %e, "supervisor: kvm service task join failed"),
            Err(_)         => warn!(
                timeout = ?KVM_DRAIN_TIMEOUT,
                "supervisor: kvm drain timed out; guests may not have stopped cleanly"
            ),
        }

        // IPC, zero-copy, orchestrator bridge, and the metrics exposer hold no teardown
        // responsibility — abort is fine.
        ipc.abort(); 
        zerocp.abort(); 
        orchestrator_bridge.abort();
        if let Some(m) = &metrics_task { m.abort(); }
        
        let _ = futures::future::join(ipc, zerocp).await;
        let _ = orchestrator_bridge.await;
        
        Ok(())
    }
}

fn reap_zombies() {
    use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
    use nix::unistd::Pid;

    loop {
        match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) | Err(nix::errno::Errno::ECHILD) => break,
            Ok(status) => info!(?status, "reaped child"),
            Err(e) => { warn!(?e, "waitpid failed"); break; }
        }
    }
}

async fn wait_first<A, B, C>(
    a: &JoinHandle<A>,
    b: &JoinHandle<B>,
    c: &JoinHandle<C>,
) -> Service {
    // We can't `.await` a borrow, so we peek for completion in a loop with a
    // short sleep. The supervisor wakes promptly via the signal arms regardless;
    // this is only the "did a task die?" detector.
    loop {
        if a.is_finished() { return Service::Kvm; }
        if b.is_finished() { return Service::Ipc; }
        if c.is_finished() { return Service::Zerocopy; }
        sleep(Duration::from_millis(250)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_then_caps() {
        let mut b = Backoff::new();
        let t0 = Instant::now();
        // Restarts spaced apart so the crash window never trips.
        let mut waits = Vec::new();
        for i in 0..4u64 {
            let at = t0 + Duration::from_secs(i * 10);
            waits.push(b.on_restart(at).expect("under ceiling"));
        }
        assert_eq!(waits[0], BACKOFF_MIN);
        assert_eq!(waits[1], BACKOFF_MIN * 2);
        assert_eq!(waits[2], BACKOFF_MIN * 4);
        // Eventually capped at BACKOFF_MAX.
        assert!(waits.iter().all(|w| *w <= BACKOFF_MAX));
    }

    #[test]
    fn backoff_trips_ceiling_on_tight_crash_loop() {
        let mut b = Backoff::new();
        let t0 = Instant::now();
        // All restarts inside a single CRASH_WINDOW.
        let mut last = None;
        for i in 0..(MAX_RESTARTS_PER_WINDOW + 1) {
            last = Some(b.on_restart(t0 + Duration::from_millis(u64::from(i))));
        }
        // The (MAX+1)-th restart in-window returns None → give up.
        assert_eq!(last, Some(None));
    }

    #[test]
    fn backoff_recovers_after_window_passes() {
        let mut b = Backoff::new();
        let t0 = Instant::now();
        // Fill the window right up to the ceiling.
        for i in 0..MAX_RESTARTS_PER_WINDOW {
            assert!(b.on_restart(t0 + Duration::from_millis(u64::from(i))).is_some());
        }
        // A restart well after the window prunes the old ones and is allowed.
        let later = t0 + CRASH_WINDOW + Duration::from_secs(1);
        assert!(b.on_restart(later).is_some(), "old crashes should have aged out");
    }
}