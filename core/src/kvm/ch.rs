//! Cloud Hypervisor backend (Phase 4).
//!
//! Implements [`Hypervisor`] against a real `cloud-hypervisor` process. The
//! lifecycle is:
//!
//! 1. Assemble the `cloud-hypervisor --api-socket …` argv from the [`VmSpec`].
//! 2. Hand it to the sandbox [`Manager`] so the hypervisor runs under the
//!    host-side isolation ring (Landlock/seccomp/caps), then spawn it.
//! 3. Wait for the API socket to appear, then drive the guest through the
//!    Cloud Hypervisor REST API: `vm.create` → `vm.boot`.
//! 4. On shutdown, `vm.shutdown` over the API, then reap the child.
//!
//! ## Why we speak HTTP by hand
//!
//! Cloud Hypervisor's control plane is plain HTTP/1.1 over a Unix domain
//! socket — no TLS, no chunked bodies for the calls we make, single request per
//! connection. Pulling `hyper`/`reqwest` (and a TLS stack) for that is a lot of
//! dependency surface for a handful of fixed-shape PUTs, and it cuts against
//! the workspace's minimal-deps mandate. [`unix_http`] is ~40 lines of
//! request-response over `tokio::net::UnixStream` and is unit-tested against a
//! stub server that speaks the same framing.
//!
//! Feature-gated on `kvm-backend` so the default `cargo check` stays portable
//! on machines without `/dev/kvm`.

#![cfg(feature = "kvm-backend")]

use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::{sleep, Instant};
use tracing::{info, instrument, warn};

use super::{Hypervisor, VmHandle, VmId, VmSpec};
use crate::config::KvmConfig;
use crate::error::{Error, Result};
use crate::sandbox::{self, WorkloadId};

/// Directory for per-VM API sockets and scratch state. Kept under `/run` so it
/// lives on tmpfs and vanishes on reboot.
const RUN_DIR: &str = "/run/arcadia";

/// How long to wait for the hypervisor to create its API socket before giving
/// up. Cloud Hypervisor opens the socket within a few ms of exec; a full second
/// is generous headroom that still fails fast if the binary is missing.
const API_SOCKET_TIMEOUT: Duration = Duration::from_secs(1);

/// Cloud Hypervisor backend. Holds the sandbox manager (every launch goes
/// through it) and the daemon KVM config for defaults.
pub struct Backend {
    sandbox: sandbox::Manager,
    #[allow(dead_code)] // used once per-VM defaults (mem/vcpus) are read from cfg
    cfg:     KvmConfig,
    /// `cloud-hypervisor` binary path. Field (not a const) so tests can point
    /// it at a stub and the operator can override via config later.
    binary:  PathBuf,
    /// cgroup v2 slice name (e.g. `arcadia.slice`) used to locate each VM's
    /// leaf cgroup for the Phase-6 egress classification. Mirrors
    /// `sched::Plan::slice_name`; defaults to `arcadia.slice`.
    slice_name: String,
}

impl Backend {
    /// Construct a backend with the default `/usr/bin/cloud-hypervisor` binary.
    #[must_use]
    pub fn new(cfg: KvmConfig, sandbox: sandbox::Manager) -> Self {
        // Prefer the live scheduler plan's slice (set by `sched::bootstrap`) so
        // the netns/cgroup attach point matches where the vCPU cgroup actually
        // lives; fall back to the conventional name before bootstrap runs.
        let slice_name = crate::sched::plan()
            .map(|p| p.slice_name.clone())
            .unwrap_or_else(|| "arcadia.slice".to_owned());
        Self { sandbox, cfg, binary: PathBuf::from("/usr/bin/cloud-hypervisor"), slice_name }
    }

    /// Path of the per-VM API socket.
    fn api_socket_path(id: VmId) -> PathBuf {
        PathBuf::from(RUN_DIR).join(format!("vm-{:016x}.sock", id.0))
    }

    /// Per-VM scratch workspace handed to the sandbox as its writable root.
    fn workspace_path(id: VmId) -> PathBuf {
        PathBuf::from(RUN_DIR).join(format!("vm-{:016x}", id.0))
    }

    /// Build the `cloud-hypervisor` argv for this spec. Split out so the launch
    /// path is testable without spawning anything.
    fn build_argv(&self, spec: &VmSpec, api_socket: &Path) -> Vec<String> {
        let mut argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "--api-socket".into(),
            api_socket.to_string_lossy().into_owned(),
            "--cpus".into(),
            format!("boot={}", spec.vcpus),
            "--memory".into(),
            format!("size={}M", spec.memory_mib),
            "--kernel".into(),
            spec.kernel.to_string_lossy().into_owned(),
            // vsock device so the guest can dial the host orchestrator.
            "--vsock".into(),
            format!("cid={},socket={}.vsock", spec.vsock_cid, api_socket.display()),
        ];
        if let Some(rootfs) = &spec.rootfs {
            argv.push("--disk".into());
            argv.push(format!("path={}", rootfs.display()));
        }
        argv
    }
}

#[async_trait]
impl Hypervisor for Backend {
    #[instrument(skip(self), fields(vm = spec.id.0, cid = spec.vsock_cid))]
    async fn launch(&self, spec: VmSpec) -> Result<VmHandle> {
        let api_socket = Self::api_socket_path(spec.id);
        let workspace = Self::workspace_path(spec.id);
        tokio::fs::create_dir_all(&workspace)
            .await
            .map_err(|e| Error::Kvm(format!("create workspace {}: {e}", workspace.display())))?;

        // Provision the per-VM network namespace + egress classification
        // (Phase 6 seam) before we spawn, so Partner 2's egress firewall has a
        // named netns and cgroup attach point ready by the time the guest boots.
        // Best-effort like vCPU placement: a netns failure logs but doesn't fail
        // the launch — the guest still runs, just without the isolation seam.
        // The actual egress lockdown (attaching the eBPF/nft policy) is Partner
        // 2's Month-3 work; we only guarantee the namespace exists and is named.
        let netns = match crate::network::provision_vm(spec.id, &self.slice_name) {
            Ok(net) => {
                info!(
                    netns = %net.netns.name,
                    class = %net.egress.class_id,
                    "per-VM network namespace provisioned"
                );
                Some(net.netns.name)
            }
            Err(e) => {
                warn!(error = %e, "network provisioning failed; guest runs without dedicated netns");
                None
            }
        };

        let argv = self.build_argv(&spec, &api_socket);
        let workload = WorkloadId::from(spec.id.0);
        let prepared = self.sandbox.prepare(&workload, workspace, argv)?;

        // Spawn the (possibly sandbox-wrapped) hypervisor. We keep it detached:
        // the supervisor's SIGCHLD reaper owns the wait, and we track the pid on
        // the handle for placement + shutdown.
        let mut cmd = prepared.into_command()?;
        cmd.kill_on_drop(false);
        let child = cmd
            .spawn()
            .map_err(|e| Error::Kvm(format!("spawn cloud-hypervisor: {e}")))?;
        let child_pid = child
            .id()
            .ok_or_else(|| Error::Kvm("hypervisor child exited before yielding a pid".into()))?;

        // Wait for the control socket, then create + boot the guest.
        wait_for_socket(&api_socket, API_SOCKET_TIMEOUT).await?;
        let vm_config = vm_create_body(&spec, &api_socket);
        unix_http::put(&api_socket, "/api/v1/vm.create", Some(&vm_config)).await?;
        unix_http::put(&api_socket, "/api/v1/vm.boot", None).await?;

        // Now that the guest is booted, the hypervisor has spawned its vCPU
        // threads. Pin them to dedicated compute CPUs + promote to SCHED_FIFO so
        // housekeeping can't preempt them. Best-effort: a placement failure logs
        // but doesn't fail the launch — an un-pinned guest still runs correctly,
        // just without the latency isolation.
        match super::placement::place_vcpus(spec.id, child_pid) {
            Ok(report) => info!(
                placed = report.bindings.len(),
                fifo = report.fifo_count,
                "vCPU placement applied"
            ),
            Err(e) => warn!(error = %e, "vCPU placement failed; guest runs unpinned"),
        }

        info!(pid = child_pid, socket = %api_socket.display(), "cloud-hypervisor guest booted");
        Ok(VmHandle {
            id:         spec.id,
            api_socket,
            child_pid,
            vsock_cid:  spec.vsock_cid,
            netns,
        })
    }

    #[instrument(skip(self), fields(vm = id.0))]
    async fn shutdown(&self, id: VmId) -> Result<()> {
        let api_socket = Self::api_socket_path(id);
        // Ask the guest to power off cleanly. A missing socket means the VM is
        // already gone — treat that as success rather than erroring on teardown.
        match unix_http::put(&api_socket, "/api/v1/vm.shutdown", None).await {
            Ok(()) => {}
            Err(e) => warn!(vm = id.0, error = %e, "vm.shutdown API call failed; VM may be gone"),
        }
        // Best-effort cleanup of the socket + scratch dir. Errors are logged,
        // not propagated — the guest is down either way.
        let _ = tokio::fs::remove_file(&api_socket).await;
        let _ = tokio::fs::remove_dir_all(Self::workspace_path(id)).await;
        // Tear down the per-VM network namespace (Phase 6). Idempotent + best-
        // effort: a missing netns is the desired end state, so we only log.
        if let Err(e) = crate::network::teardown_vm(id) {
            warn!(vm = id.0, error = %e, "netns teardown failed; may leak a /run/netns entry");
        }
        Ok(())
    }
}

/// Poll for the API socket to appear. Cloud Hypervisor creates it shortly after
/// exec; we spin at a coarse interval so a fast start doesn't burn CPU.
async fn wait_for_socket(path: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if path.exists() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Error::Kvm(format!(
                "cloud-hypervisor did not create {} within {timeout:?}",
                path.display()
            )));
        }
        sleep(Duration::from_millis(5)).await;
    }
}

/// Minimal `vm.create` request body. Cloud Hypervisor accepts a JSON `VmConfig`;
/// we emit only the fields the spec pins and let the hypervisor default the
/// rest. Hand-built (not `serde_json::json!`) to keep the shape obvious. The
/// vsock unix socket is derived from the API socket path so it matches the argv.
fn vm_create_body(spec: &VmSpec, api_socket: &Path) -> String {
    let kernel = spec.kernel.display();
    let mut disks = String::new();
    if let Some(rootfs) = &spec.rootfs {
        disks = format!(r#","disks":[{{"path":"{}"}}]"#, rootfs.display());
    }
    format!(
        r#"{{"cpus":{{"boot_vcpus":{},"max_vcpus":{}}},"memory":{{"size":{}}},"payload":{{"kernel":"{}"}},"vsock":{{"cid":{},"socket":"{}.vsock"}}{}}}"#,
        spec.vcpus,
        spec.vcpus,
        u64::from(spec.memory_mib) * 1024 * 1024,
        kernel,
        spec.vsock_cid,
        api_socket.display(),
        disks,
    )
}

/// HTTP/1.1-over-Unix-socket client for the Cloud Hypervisor control plane.
mod unix_http {
    use std::path::Path;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    use crate::error::{Error, Result};

    /// Issue a `PUT` to `path` on the API socket with an optional JSON body,
    /// and validate the status line is 2xx. Cloud Hypervisor replies with an
    /// empty body (204) for `vm.boot`/`vm.shutdown` and 204 for `vm.create`.
    ///
    /// # Errors
    /// [`Error::Kvm`] on connect/transport failure or a non-2xx status.
    pub async fn put(socket: &Path, path: &str, body: Option<&str>) -> Result<()> {
        let mut stream = UnixStream::connect(socket)
            .await
            .map_err(|e| Error::Kvm(format!("connect {}: {e}", socket.display())))?;

        let body = body.unwrap_or("");
        let request = format!(
            "PUT {path} HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
        );
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| Error::Kvm(format!("write {path}: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| Error::Kvm(format!("flush {path}: {e}")))?;

        // `Connection: close` means the server closes after replying, so read
        // to EOF and parse the status line. Responses are tiny (status + a
        // short body at most), so buffering the whole thing is fine.
        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .await
            .map_err(|e| Error::Kvm(format!("read {path}: {e}")))?;
        check_status(path, &resp)
    }

    /// Validate the HTTP status line reports 2xx.
    fn check_status(path: &str, resp: &[u8]) -> Result<()> {
        let text = String::from_utf8_lossy(resp);
        let status_line = text
            .lines()
            .next()
            .ok_or_else(|| Error::Kvm(format!("{path}: empty response")))?;
        // "HTTP/1.1 204 No Content" → the code is the second whitespace token.
        let code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse::<u16>().ok())
            .ok_or_else(|| Error::Kvm(format!("{path}: unparseable status line {status_line:?}")))?;
        if (200..300).contains(&code) {
            Ok(())
        } else {
            Err(Error::Kvm(format!("{path}: hypervisor returned HTTP {code}")))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn accepts_2xx() {
            assert!(check_status("/x", b"HTTP/1.1 204 No Content\r\n\r\n").is_ok());
            assert!(check_status("/x", b"HTTP/1.1 200 OK\r\n\r\n").is_ok());
        }

        #[test]
        fn rejects_4xx_5xx() {
            assert!(check_status("/x", b"HTTP/1.1 404 Not Found\r\n\r\n").is_err());
            assert!(check_status("/x", b"HTTP/1.1 500 Internal Server Error\r\n\r\n").is_err());
        }

        #[test]
        fn rejects_garbage() {
            assert!(check_status("/x", b"not http\r\n").is_err());
            assert!(check_status("/x", b"").is_err());
        }

        /// End-to-end over a real Unix socket: a stub server accepts one
        /// connection, replies 204, and we assert `put` succeeds. Exercises the
        /// connect → write → read-to-EOF → parse path without a hypervisor.
        #[tokio::test]
        async fn put_round_trips_against_stub() {
            use tokio::io::AsyncReadExt as _;
            use tokio::net::UnixListener;

            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("stub.sock");
            let listener = UnixListener::bind(&sock).unwrap();

            let server = tokio::spawn(async move {
                let (mut conn, _) = listener.accept().await.unwrap();
                // Drain the request so the client's write doesn't stall, then
                // reply and close.
                let mut buf = [0u8; 512];
                let _ = conn.read(&mut buf).await.unwrap();
                conn.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                conn.flush().await.unwrap();
            });

            put(&sock, "/api/v1/vm.boot", None).await.expect("put ok");
            server.await.unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditConfig, AuditLogger};
    use crate::sandbox::SandboxConfig;

    fn backend() -> Backend {
        let audit = AuditLogger::open(&AuditConfig { log_path: None, buffer_mb: 1 }).unwrap();
        let sandbox = sandbox::Manager::new(SandboxConfig::default(), audit);
        Backend::new(KvmConfig::default(), sandbox)
    }

    #[test]
    fn api_socket_path_is_id_derived() {
        let p = Backend::api_socket_path(VmId(0x2a));
        assert_eq!(p, PathBuf::from("/run/arcadia/vm-000000000000002a.sock"));
    }

    #[test]
    fn build_argv_pins_spec_fields() {
        let b = backend();
        let spec = VmSpec {
            id:         VmId(1),
            vcpus:      4,
            memory_mib: 1024,
            kernel:     PathBuf::from("/boot/guest-bzImage"),
            rootfs:     Some(PathBuf::from("/var/lib/arcadia/rootfs.img")),
            vsock_cid:  9,
        };
        let socket = Backend::api_socket_path(spec.id);
        let argv = b.build_argv(&spec, &socket);

        assert_eq!(argv[0], "/usr/bin/cloud-hypervisor");
        assert!(argv.iter().any(|a| a == "boot=4"), "vcpus not pinned: {argv:?}");
        assert!(argv.iter().any(|a| a == "size=1024M"), "memory not pinned: {argv:?}");
        assert!(argv.iter().any(|a| a == "/boot/guest-bzImage"), "kernel not pinned: {argv:?}");
        assert!(argv.iter().any(|a| a.contains("cid=9")), "vsock cid not pinned: {argv:?}");
        assert!(argv.iter().any(|a| a.contains("rootfs.img")), "rootfs not attached: {argv:?}");
    }

    #[test]
    fn vm_create_body_scales_memory_to_bytes() {
        let spec = VmSpec {
            id:         VmId(1),
            vcpus:      2,
            memory_mib: 512,
            kernel:     PathBuf::from("/k"),
            rootfs:     None,
            vsock_cid:  3,
        };
        let socket = Backend::api_socket_path(spec.id);
        let body = vm_create_body(&spec, &socket);
        // 512 MiB = 536870912 bytes.
        assert!(body.contains(r#""size":536870912"#), "body: {body}");
        assert!(body.contains(r#""boot_vcpus":2"#), "body: {body}");
        assert!(!body.contains("disks"), "no rootfs → no disks key: {body}");
    }
}
