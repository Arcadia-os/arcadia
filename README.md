# Arcadia Core OS & Hypervisor

## Multi-Repo Architecture

- Console -> Bridge (HTTP/JSON): POST http://127.0.0.1:8080/api/v1/jobs/submit
- Bridge -> Worker (gRPC): arcadia.WorkerNode/ReceiveChunk on 127.0.0.1:50051 (arcadia-cli/orchestrator-bridge/proto/arcadia.proto)
- Bridge <-> Solana: Derives ComputeJob PDAs and settles against ARCADIA_PROGRAM_ID on Devnet/Localnet
