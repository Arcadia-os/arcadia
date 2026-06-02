//! Command-line surface for `arcadia-init`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(name = "arcadia-init", version, about = "Arcadia OS PID 1 orchestrator")]
pub struct Cli {
    /// Run as a normal user-level supervisor (no mounts, no PID-1 assumptions).
    /// Default for dev/test loops.
    #[arg(long, env = "ARCADIA_USERSPACE")]
    pub userspace: bool,

    /// Path to the daemon config (TOML). Falls back to `/etc/arcadia/daemon.toml`
    /// and then to built-in defaults.
    #[arg(long, env = "ARCADIA_CONFIG")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Default. Boot the supervisor loop.
    Run,
    /// Month-2 benchmark suite. Runs locally; produces a Prometheus dump on stdout.
    Bench(BenchArgs),
}

#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Which subsystem to benchmark.
    #[arg(value_enum)]
    pub target: BenchTarget,

    /// Number of iterations. Defaults are deliberately small so `cargo test`
    /// stays fast; production runs override with `--iterations`.
    #[arg(long, default_value_t = 1_000)]
    pub iterations: u64,

    /// Worker count for benches that scale across compute CPUs (sched today,
    /// zerocopy/IPC later). Defaults to 1 so the small `cargo test` run stays
    /// deterministic; production reports usually want one worker per compute CPU.
    #[arg(long, default_value_t = 1)]
    pub workers: u32,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum BenchTarget {
    /// CPU scheduler: affinity + SCHED_FIFO latency.
    Sched,
    /// Zero-copy NIC↔GPU pipeline (AF_XDP loopback in localhost mode).
    Zerocopy,
    /// Host↔guest vsock IPC throughput.
    Ipc,
}
