//! Arcadia OS PID 1 — `arcadia-init`.
//!
//! Replaces systemd/init on the stripped Linux base layer. Owns:
//! - Early boot: mounting `/proc`, `/sys`, `/dev`, `/run`, hostname, urandom seeding.
//! - Process supervision: SIGCHLD reaping, signal forwarding, panic-on-PID-1-death policy.
//! - KVM MicroVM lifecycle (Cloud Hypervisor compatible).
//! - cgroup v2 + CPU affinity for compute jobs.
//! - vsock IPC to MicroVM guests.
//! - Zero-copy NIC↔GPU pipeline (AF_XDP primary, GPUDirect RDMA fallback).
//!
//! Run modes:
//! - `arcadia-init`                 — PID 1 boot (production).
//! - `arcadia-init --userspace`     — Run as a normal user-level supervisor (dev/test).
//! - `arcadia-init bench …`         — Benchmark subcommands (Month-2 deliverable).

use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Parser;
use tracing::{info, warn};

use arcadia_core::boot::{self, ShutdownAction};
use arcadia_core::{Cli, Daemon, sandbox};

fn main() -> ExitCode {
    // Sandbox re-exec gate. The host-side process isolation layer
    // (vendor/agent-isolate/crates/agent-sandbox) uses a fork+re-exec pattern:
    // the parent unshares namespaces and execs `arcadia-init` again with the
    // `__PIPELOCK_SANDBOX_INIT=1` env marker. The re-exec'd child detects
    // the marker here and applies seccomp/Landlock/caps BEFORE the tokio
    // runtime is constructed — bringing tokio up in a process that's about
    // to `unshare(CLONE_NEWPID)` deadlocks the runtime. See `core/src/sandbox`
    // for the protocol details.
    if sandbox::is_sandbox_init() {
        sandbox::run_sandbox_init();
    }

    let cli = Cli::parse();
    // Capture before `cli` is moved into bootstrap: it decides whether a return
    // from the supervisor means "reboot the box" (PID 1) or "exit the process".
    let userspace = cli.userspace;

    if let Err(err) = init_logging(&cli) {
        eprintln!("arcadia-init: failed to initialise logging: {err:?}");
        return ExitCode::from(2);
    }

    info!(
        version = env!("CARGO_PKG_VERSION"),
        pid = std::process::id(),
        userspace = cli.userspace,
        "arcadia-init starting"
    );

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("arcadia-rt")
        .build()
        .context("build tokio runtime")
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("arcadia-init: tokio runtime: {err:?}");
            return ExitCode::from(3);
        }
    };

    let result: Result<()> = rt.block_on(async {
        let daemon = Daemon::bootstrap(cli).await.context("daemon bootstrap")?;
        daemon.run().await
    });

    // In `--userspace` mode we're a normal process: just exit with a code. As
    // real PID 1, returning from `main` panics the kernel, so we must hand off
    // to `reboot(2)` explicitly — a clean shutdown powers off, a fault reboots
    // (fail closed rather than limp on in an undefined state).
    match (userspace, result) {
        (true, Ok(())) => {
            info!("arcadia-init shutting down cleanly");
            ExitCode::SUCCESS
        }
        (true, Err(err)) => {
            warn!(error = ?err, "arcadia-init terminated with error");
            ExitCode::from(1)
        }
        (false, outcome) => {
            let action = match &outcome {
                Ok(()) => {
                    info!("arcadia-init: supervisor exited cleanly; powering off");
                    ShutdownAction::PowerOff
                }
                Err(err) => {
                    warn!(error = ?err, "arcadia-init: supervisor faulted; rebooting (fail-closed)");
                    ShutdownAction::Reboot
                }
            };
            // Never returns on success. If reboot(2) is rejected (shouldn't
            // happen as PID 1), fall through to a non-zero exit so the kernel
            // panic that follows at least carries our logs.
            match boot::shutdown_system(action) {
                Ok(never) => match never {},
                Err(e) => {
                    warn!(error = ?e, "arcadia-init: reboot(2) failed; exiting to kernel");
                    ExitCode::from(1)
                }
            }
        }
    }
}

fn init_logging(cli: &Cli) -> Result<()> {
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};

    let filter = EnvFilter::try_from_env("ARCADIA_LOG")
        .unwrap_or_else(|_| EnvFilter::new(if cli.userspace { "info" } else { "info,arcadia_core=debug" }));

    let fmt_layer = fmt::layer()
        .with_target(true)
        .with_thread_ids(false)
        .with_level(true);

    tracing_subscriber::registry()
        .with(filter)
        .with(fmt_layer)
        .try_init()
        .context("install global tracing subscriber")?;

    Ok(())
}
