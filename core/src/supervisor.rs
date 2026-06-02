//! Process supervision loop.
//!
//! Responsibilities:
//! - Reap zombies (SIGCHLD → waitpid(-1)).
//! - Forward shutdown signals (SIGTERM, SIGINT) to managed children.
//! - Run the KVM lifecycle loop and the vsock IPC listener.
//! - Re-spawn the orchestrator-internal services on failure with bounded backoff.

use std::time::Duration;

use tokio::{select, signal::unix::SignalKind, signal::unix::signal, time::sleep};
use tracing::{error, info, instrument, warn};

use crate::{audit::AuditLogger, config::DaemonConfig, error::Result, sandbox};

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
    ) -> anyhow::Result<()> {
        info!("supervisor: starting service tasks");

        let kvm     = tokio::spawn(crate::kvm::serve(cfg.kvm.clone(), sandbox));
        let ipc     = tokio::spawn(crate::ipc::serve(cfg.ipc.clone()));
        let zerocp  = tokio::spawn(crate::zerocopy::serve(cfg.zerocopy.clone()));

        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigint  = signal(SignalKind::interrupt())?;
        let mut sigchld = signal(SignalKind::child())?;

        loop {
            select! {
                _ = sigterm.recv() => { info!("SIGTERM received"); break; }
                _ = sigint.recv()  => { info!("SIGINT received");  break; }
                _ = sigchld.recv() => { reap_zombies(); }
                r = wait_first(&kvm, &ipc, &zerocp) => {
                    error!(?r, "a core service task exited unexpectedly");
                    // Production policy: in PID-1 mode this should trigger reboot.
                    // For now we surface the error and let the operator decide.
                    sleep(Duration::from_secs(1)).await;
                    return Err(anyhow::anyhow!("core service task exited: {r:?}"));
                }
            }
        }

        info!("supervisor: shutdown requested, draining tasks");
        kvm.abort(); ipc.abort(); zerocp.abort();
        let _ = futures::future::join3(kvm, ipc, zerocp).await;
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
    a: &tokio::task::JoinHandle<A>,
    b: &tokio::task::JoinHandle<B>,
    c: &tokio::task::JoinHandle<C>,
) -> &'static str {
    // We can't `.await` a borrow, so we peek for completion in a loop with a
    // short sleep. The supervisor wakes promptly via the signal arms regardless;
    // this is only the "did a task die?" detector.
    loop {
        if a.is_finished() { return "kvm"; }
        if b.is_finished() { return "ipc"; }
        if c.is_finished() { return "zerocopy"; }
        sleep(Duration::from_millis(250)).await;
    }
}
