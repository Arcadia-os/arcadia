//! Arcadia OS core library.
//!
//! Everything here is consumed by the `arcadia-init` binary. Splitting the logic
//! into a library crate keeps `main.rs` tiny and makes the interesting bits
//! unit-testable without booting a real PID 1.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod audit;
pub mod boot;
pub mod cli;
pub mod config;
pub mod error;
pub mod ipc;
pub mod kvm;
pub mod metrics;
pub mod network;
pub mod sandbox;
pub mod sched;
pub mod secrets;
pub mod supervisor;
pub mod tee;
pub mod zerocopy;

pub use cli::{Cli, Command};
pub use error::{Error, Result};

use anyhow::Context as _;
use tracing::{info, instrument};

/// The top-level daemon state. Constructed once at boot, then `run()` drives the
/// supervisor loop until shutdown or a fatal error.
pub struct Daemon {
    cli:        Cli,
    config:     config::DaemonConfig,
    supervisor: supervisor::Supervisor,
    /// Shared audit logger. Cloned into the sandbox manager and any
    /// subsystem that needs to emit BLAKE3-chained events.
    audit:      audit::AuditLogger,
    /// Sandbox manager. Holds the policy template + audit handle and is
    /// asked for a `Prepared` launch every time the supervisor brings up a
    /// MicroVM-adjacent process.
    sandbox:    sandbox::Manager,
}

impl Daemon {
    /// Build the daemon: parse config, set up mounts (in PID-1 mode), install
    /// signal handlers, and prepare the cgroup hierarchy.
    ///
    /// Bootstrap is split into small, separately testable phases so we can
    /// run them piecewise from `--userspace` mode.
    #[instrument(skip_all, fields(userspace = cli.userspace))]
    pub async fn bootstrap(cli: Cli) -> anyhow::Result<Self> {
        let config = config::DaemonConfig::load(cli.config.as_deref())
            .context("load daemon config")?;
        // Enforce config invariants before we act on them. In PID-1 mode a bad
        // config is fatal (loud); userspace mode logs and continues.
        config.validate(cli.userspace).context("validate daemon config")?;

        // Bring the metrics registry up first thing so every subsystem's handle
        // exists regardless of whether `sched::bootstrap` runs (userspace mode
        // may skip parts of it). Idempotent.
        metrics::init();

       if !cli.userspace {
            boot::early_mounts().context("early mounts")?;

           

            boot::seed_environment().context("seed environment")?;
        } else {
            info!("userspace mode: skipping early mounts");
        }

        sched::bootstrap(&config.sched, cli.userspace).context("scheduler bootstrap")?;

        let audit = open_audit(&config.audit, cli.userspace)?;
        let sandbox = sandbox::Manager::new(config.sandbox.clone(), audit.clone());

        let supervisor = supervisor::Supervisor::new(&config).context("supervisor init")?;

        Ok(Self { cli, config, supervisor, audit, sandbox })
    }

    /// Drive the supervisor loop. Returns only on clean shutdown or fatal error.
    #[instrument(skip_all)]
        pub async fn run(self) -> anyhow::Result<()> {
        let userspace = self.cli.userspace;
        match self.cli.command {
            None | Some(Command::Run) => self.supervisor.run(self.config, self.sandbox, self.audit, userspace).await,
            Some(Command::Bench(args)) => {
                // Benchmarks are part of the Month-2 deliverable but live behind a
                // subcommand so the production boot path stays clean.
                arcadia_bench(args, self.config).await
            }
            Some(Command::BenchLaunch(args)) => {
                // Phase-4 end-to-end launch smoke. Needs the sandbox manager
                // (every launch goes through it) plus the KVM + IPC config.
                kvm::bench::run(args, self.config, self.sandbox).await
            }
        }
    }
}

/// Open the audit log with `--userspace` fallback. In PID-1 mode any failure
/// is fatal: an unverifiable evidence chain is a hard "stop the daemon" event.
/// In `--userspace` mode we degrade to the tracing-only sink so dev workflows
/// (`cargo run -- bench …`) don't trip on a missing `/var/log/arcadia` dir.
fn open_audit(cfg: &audit::AuditConfig, userspace: bool) -> anyhow::Result<audit::AuditLogger> {
    match audit::AuditLogger::open(cfg) {
        Ok(log) => Ok(log),
        Err(e) if userspace => {
            tracing::warn!(
                error = %e,
                "audit: log open failed in userspace mode; falling back to tracing-only sink",
            );
            audit::AuditLogger::open(&audit::AuditConfig { log_path: None, buffer_mb: cfg.buffer_mb })
                .context("open audit log (userspace fallback)")
        }
        Err(e) => Err(e).context("open audit log"),
    }
}

#[instrument(skip_all)]
async fn arcadia_bench(
    args: cli::BenchArgs,
    _config: config::DaemonConfig,
) -> anyhow::Result<()> {
    use cli::BenchTarget;
    info!(?args.target, iterations = args.iterations, "running benchmark");
    match args.target {
        BenchTarget::Sched     => sched::bench::run(args.iterations, args.workers).await,
        BenchTarget::Zerocopy  => zerocopy::bench::run(args.iterations).await,
        BenchTarget::Ipc       => ipc::bench::run(args.iterations).await,
    }
}
