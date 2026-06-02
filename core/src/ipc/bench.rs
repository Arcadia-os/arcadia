//! vsock RTT micro-benchmark.
//!
//! When built with `--features localhost`, the bench spins up the real
//! `ipc::Listener` on `VMADDR_CID_LOCAL` and a client `VsockStream` that
//! round-trips `iterations` payloads. We report p50/p99/p999 RTT and overall
//! throughput.
//!
//! Without the feature (or if `vhost_vsock` isn't loaded), the bench falls
//! back to a tokio mpsc baseline so we still produce a number. The metric is
//! comparable across the two backends — mpsc is the "ideal in-process" bar.

use std::time::Instant;

use tracing::{info, warn};

pub async fn run(iterations: u64) -> anyhow::Result<()> {
    if iterations == 0 {
        anyhow::bail!("bench ipc: iterations must be > 0");
    }
    let baseline = mpsc_baseline(iterations).await?;
    print_summary("mpsc-baseline", &baseline);

    #[cfg(feature = "localhost")]
    {
        match vsock_rtt(iterations).await {
            Ok(s) => print_summary("vsock-localhost", &s),
            Err(e) => warn!(error = %e, "vsock RTT skipped (likely no vhost_vsock); see mpsc baseline above"),
        }
    }
    #[cfg(not(feature = "localhost"))]
    {
        warn!("build with --features localhost to run the vsock RTT arm");
    }
    Ok(())
}

#[derive(Debug)]
struct Summary {
    iterations: u64,
    samples_ns: Vec<u64>,
}

async fn mpsc_baseline(iterations: u64) -> anyhow::Result<Summary> {
    // Half-duplex echo through a tokio mpsc pair. This is the in-process
    // "ideal" bar — anything vsock measures is the cost of crossing the
    // kernel boundary on top.
    let (req_tx, mut req_rx) = tokio::sync::mpsc::channel::<u64>(1);
    let (resp_tx, mut resp_rx) = tokio::sync::mpsc::channel::<u64>(1);
    let echo = tokio::spawn(async move {
        while let Some(v) = req_rx.recv().await {
            let _ = resp_tx.send(v).await;
        }
    });

    let mut samples = Vec::with_capacity(iterations as usize);
    for i in 0..iterations {
        let t0 = Instant::now();
        req_tx.send(i).await?;
        let _ = resp_rx.recv().await.expect("echo");
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    drop(req_tx);
    let _ = echo.await;
    Ok(Summary { iterations, samples_ns: samples })
}

#[cfg(feature = "localhost")]
async fn vsock_rtt(iterations: u64) -> anyhow::Result<Summary> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_vsock::{VsockAddr, VsockStream, VMADDR_CID_LOCAL};

    use crate::config::IpcConfig;
    use crate::ipc::Listener;

    // Pick a port from the high ephemeral range to avoid collisions.
    let port: u32 = 51_500 + (std::process::id() % 1000);
    let cfg = IpcConfig { host_cid: VMADDR_CID_LOCAL, listen_port: port };
    let listener = Listener::bind(&cfg)
        .map_err(|e| anyhow::anyhow!("listener bind: {e}"))?;
    let server = tokio::spawn(listener.run());

    let mut client = VsockStream::connect(VsockAddr::new(VMADDR_CID_LOCAL, port))
        .await?;

    let payload = vec![0xa5u8; 64];
    let len_bytes = (payload.len() as u32).to_le_bytes();
    let mut hdr_buf = [0u8; 4];
    let mut body_buf = vec![0u8; payload.len()];

    let mut samples = Vec::with_capacity(iterations as usize);
    for _ in 0..iterations {
        let t0 = Instant::now();
        client.write_all(&len_bytes).await?;
        client.write_all(&payload).await?;
        client.flush().await?;
        client.read_exact(&mut hdr_buf).await?;
        client.read_exact(&mut body_buf).await?;
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    drop(client);
    server.abort();
    Ok(Summary { iterations, samples_ns: samples })
}

fn print_summary(arm: &str, s: &Summary) {
    let mut samples = s.samples_ns.clone();
    samples.sort_unstable();
    let count = samples.len();
    let min = *samples.first().unwrap_or(&0);
    let max = *samples.last().unwrap_or(&0);
    let p50  = percentile(&samples, 50.0);
    let p99  = percentile(&samples, 99.0);
    let p999 = percentile(&samples, 99.9);
    let sum: u64 = samples.iter().sum();
    let mean = if count == 0 { 0 } else { sum / count as u64 };

    info!(
        arm,
        iterations = s.iterations,
        min_ns = min,
        p50_ns = p50,
        p99_ns = p99,
        p999_ns = p999,
        max_ns = max,
        mean_ns = mean,
        "ipc bench arm"
    );

    println!("# HELP ipc_rtt_ns Vsock/MPSC round-trip latency (ns).");
    println!("# TYPE ipc_rtt_ns summary");
    println!("ipc_rtt_ns{{arm=\"{arm}\",quantile=\"0.5\"}} {p50}");
    println!("ipc_rtt_ns{{arm=\"{arm}\",quantile=\"0.99\"}} {p99}");
    println!("ipc_rtt_ns{{arm=\"{arm}\",quantile=\"0.999\"}} {p999}");
    println!("ipc_rtt_ns_sum{{arm=\"{arm}\"}} {sum}");
    println!("ipc_rtt_ns_count{{arm=\"{arm}\"}} {count}");
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() { return 0; }
    let rank = ((pct / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mpsc_smoke_runs_few_iterations() {
        let s = mpsc_baseline(64).await.unwrap();
        assert_eq!(s.samples_ns.len(), 64);
    }
}
