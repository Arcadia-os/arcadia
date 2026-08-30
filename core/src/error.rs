//! Shared error types.
//!
//! Internal modules return `crate::Result<T>` (a `thiserror` enum). The binary
//! layer (`main.rs`, `lib.rs::Daemon`) uses `anyhow::Result` to attach context.
//! Keep boundaries clean: don't leak `anyhow` into library APIs.

use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o: {0}")]
    Io(#[from] io::Error),

    #[error("nix syscall: {0}")]
    Nix(#[from] nix::errno::Errno),

    #[error("rustix syscall: {0}")]
    Rustix(#[from] rustix::io::Errno),

    #[error("config: {0}")]
    Config(String),

    #[error("kvm backend: {0}")]
    Kvm(String),

    #[error("ipc: {0}")]
    Ipc(String),

    #[error("zerocopy: {0}")]
    Zerocopy(String),

    #[error("scheduler: {0}")]
    Sched(String),

    #[error("supervisor: {0}")]
    Supervisor(String),

    #[error("unsupported in current build profile: {0}")]
    Unsupported(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;
