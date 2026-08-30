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
    /// Phase-4 end-to-end smoke: launch one MicroVM under the sandbox, exchange
    /// a vsock `Hello` with the guest, then shut it down. Requires the
    /// `kvm-backend` feature and a `cloud-hypervisor` binary + guest kernel.
    BenchLaunch(BenchLaunchArgs),
}

#[derive(Debug, Args)]
pub struct BenchLaunchArgs {
    /// Guest kernel image (bzImage / PVH). Must exist; the hypervisor boots it.
    #[arg(long, env = "ARCADIA_GUEST_KERNEL")]
    pub kernel: PathBuf,

    /// Optional guest rootfs / disk image.
    #[arg(long, env = "ARCADIA_GUEST_ROOTFS")]
    pub rootfs: Option<PathBuf>,

    /// vsock context id to assign the guest. Defaults to 3 (first id above the
    /// reserved 0–2 range).
    #[arg(long, default_value_t = 3)]
    pub vsock_cid: u32,

    /// How long to wait for the guest to dial back over vsock before giving up.
    #[arg(long, default_value_t = 10)]
    pub timeout_secs: u64,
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
