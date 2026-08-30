//! Phase-4 end-to-end launch smoke (`arcadia-init bench-launch`).
//!
//! Ties Phases 1–4 together in one command: the sandbox wraps a real
//! `cloud-hypervisor` launch (Phase 4 + Phase 0 isolation), the vCPU threads
//! land on dedicated compute CPUs (Phase 1), and the guest dials back over
//! vsock (Phase 3) speaking the typed protocol (Phase 4.1/4.2).
//!
//! The command:
//! 1. Binds the host vsock listener on the configured host CID.
//! 2. Launches one MicroVM via [`ch::Backend`] with the operator's kernel.
//! 3. Waits up to `timeout` for the guest agent to connect and send `Hello`
//!    (the [`crate::ipc::session::Session`] logs the completed handshake).
//! 4. Shuts the guest down and cleans up.
//!
//! Gated on `kvm-backend`: without it (and without a `cloud-hypervisor` binary
//! + guest image) there's nothing to launch, so the command prints how to
//! enable it and exits cleanly rather than pretending to run.

use crate::cli::BenchLaunchArgs;
use crate::config::DaemonConfig;
use crate::sandbox;

#[cfg(feature = "kvm-backend")]
pub async fn run(
    args: BenchLaunchArgs,
    cfg: DaemonConfig,
    sandbox: sandbox::Manager,
) -> anyhow::Result<()> {
    use std::time::Duration;

    use tokio::time::sleep;
    use tracing::{info, warn};

    use crate::ipc::Listener;
    use crate::kvm::{VmId, VmSpec};

    if !args.kernel.exists() {
        anyhow::bail!("guest kernel not found: {}", args.kernel.display());
    }

    // Stand up the real KVM service actor — the exact path the supervisor runs.
    // bench-launch drives it once instead of inventing a second launch path, so
    // whatever we exercise here is what production exercises. The service's
    // registry is shared with the vsock listener so the inbound guest CID
    // resolves to its VmId.
    let (kvm, service) = crate::kvm::service(cfg.kvm.clone(), sandbox);
    let service_task = tokio::spawn(service.run());

    // Host-side vsock listener so the guest agent has something to dial. Reuses
    // the production accept loop + Session state machine + the shared registry.
    let listener = Listener::bind(&cfg.ipc)
        .map_err(|e| anyhow::anyhow!("bind host vsock listener: {e}"))?;
    info!(host_cid = cfg.ipc.host_cid, port = cfg.ipc.listen_port, "bench-launch: vsock listener up");
    let listener_task = tokio::spawn(listener.run(kvm.registry()));

    let spec = VmSpec {
        id:         VmId(1),
        vcpus:      cfg.kvm.guest_vcpus,
        memory_mib: cfg.kvm.guest_mem_mib,
        kernel:     args.kernel.clone(),
        rootfs:     args.rootfs.clone(),
        vsock_cid:  args.vsock_cid,
    };
    let vm_id = spec.id;

    info!(cid = spec.vsock_cid, "bench-launch: launching guest — expecting a vsock Hello");
    let launched = kvm.launch(spec).await?;
    println!("launched vm id={} cid={}", launched.0, args.vsock_cid);
    println!("guest vsock CID = {} (dial host CID {})", args.vsock_cid, cfg.ipc.host_cid);

    // Give the guest agent a window to connect + Hello. The Session logs
    // "guest handshake complete" when the guest dials in; that log line is what
    // CI asserts on. If the guest never connects, the window simply elapses and
    // we still tear the guest down cleanly.
    sleep(Duration::from_secs(args.timeout_secs)).await;
    info!(secs = args.timeout_secs, "bench-launch: handshake window elapsed");

    info!(vm = vm_id.0, "bench-launch: shutting guest down");
    if let Err(e) = kvm.shutdown(vm_id).await {
        warn!(error = %e, "bench-launch: shutdown reported an error");
    }

    // Dropping the handle closes the service channel; the service drains any
    // remaining guests and exits. Then stop the listener.
    drop(kvm);
    let _ = service_task.await;
    listener_task.abort();
    let _ = listener_task.await;
    Ok(())
}

#[cfg(not(feature = "kvm-backend"))]
pub async fn run(
    _args: BenchLaunchArgs,
    _cfg: DaemonConfig,
    _sandbox: sandbox::Manager,
) -> anyhow::Result<()> {
    tracing::warn!(
        "bench-launch requires the `kvm-backend` feature and a cloud-hypervisor \
         binary + guest kernel; rebuild with `--features kvm-backend`"
    );
    println!("bench-launch: no-op (build with --features kvm-backend to launch a real guest)");
    Ok(())
}
