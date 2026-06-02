# Requirements Document: Sandbox Isolation Integration

## Introduction

This document specifies the requirements for integrating the agent-isolate sandbox isolation layer into Arcadia OS. The integration adds defense-in-depth process-level isolation, secret management, and audit logging capabilities to the existing KVM MicroVM-based architecture. The agent-isolate components (agent-sandbox, agent-core, agent-recorder, agent-scanner) will be integrated into the Rust PID 1 orchestrator to provide 6-layer process isolation, compile-time secret protection, BLAKE3 hash-chained audit logging, and credential leak detection.

## Glossary

- **Orchestrator**: The Rust PID 1 daemon that manages the Arcadia OS system lifecycle
- **MicroVM**: KVM-based virtual machine instance managed by Cloud Hypervisor or Firecracker
- **TEE**: Trusted Execution Environment (Intel SGX or AMD SEV hardware encryption)
- **Workload**: An untrusted Web3 computation task executed inside a MicroVM
- **Sandbox_Manager**: The component responsible for applying 6-layer process isolation
- **Secret_Store**: The component that manages RedactedSecret instances for sensitive credentials
- **Audit_Logger**: The component that maintains BLAKE3 hash-chained audit logs
- **Leak_Scanner**: The component that detects URL and credential leaks in workload outputs
- **Landlock_LSM**: Linux Security Module providing filesystem access control
- **Seccomp_Filter**: Berkeley Packet Filter for syscall filtering
- **Namespace**: Linux kernel namespace for resource isolation (user, network, mount)
- **Capability**: Linux capability that can be dropped to reduce privilege
- **Re_Exec_Launcher**: Process pattern that re-executes itself to apply isolation layers
- **Daemon_Config**: The TOML configuration file at /etc/arcadia/daemon.toml
- **Vsock**: Virtual socket for host-guest communication
- **Attestation_Key**: Cryptographic key used for TEE remote attestation
- **Solana_Key**: Private key for Solana blockchain transactions
- **Policy_Violation**: An event where a workload attempts a forbidden operation

## Requirements

### Requirement 1: Process Isolation Layer Integration

**User Story:** As a system operator, I want workloads to run with 6-layer process isolation, so that compromised workloads cannot escape their sandbox or access unauthorized resources.

#### Acceptance Criteria

1. WHEN the Orchestrator launches a Workload, THE Sandbox_Manager SHALL apply Landlock_LSM filesystem isolation before execution
2. WHEN the Orchestrator launches a Workload, THE Sandbox_Manager SHALL apply Seccomp_Filter syscall filtering with 130 allowed syscalls before execution
3. WHEN the Orchestrator launches a Workload, THE Sandbox_Manager SHALL create isolated user, network, and mount Namespaces before execution
4. WHEN the Orchestrator launches a Workload, THE Sandbox_Manager SHALL drop all unnecessary Capabilities before execution
5. WHEN the Orchestrator launches a Workload, THE Sandbox_Manager SHALL use the Re_Exec_Launcher pattern to apply isolation layers
6. WHEN the Orchestrator launches a Workload, THE Sandbox_Manager SHALL complete isolation setup within 10 milliseconds
7. IF a Workload attempts a blocked syscall, THEN THE Seccomp_Filter SHALL terminate the Workload and log the violation
8. IF Landlock_LSM is unavailable on the kernel, THEN THE Sandbox_Manager SHALL log a warning and continue with remaining isolation layers

### Requirement 2: Secret Management Integration

**User Story:** As a security engineer, I want sensitive credentials to be protected from accidental logging or serialization, so that secrets never appear in logs, debug output, or serialized data structures.

#### Acceptance Criteria

1. THE Secret_Store SHALL wrap all Solana_Keys in RedactedSecret types
2. THE Secret_Store SHALL wrap all Vsock credentials in RedactedSecret types
3. THE Secret_Store SHALL wrap all Attestation_Keys in RedactedSecret types
4. WHEN a RedactedSecret is logged, THE Secret_Store SHALL output a redacted placeholder string instead of the secret value
5. WHEN a RedactedSecret is serialized, THE Secret_Store SHALL prevent serialization and return an error
6. WHEN a RedactedSecret is formatted for debug output, THE Secret_Store SHALL output a redacted placeholder string instead of the secret value
7. THE Secret_Store SHALL provide a secure accessor method that returns the secret value only when explicitly requested
8. THE Secret_Store SHALL implement compile-time protection to prevent accidental secret exposure

### Requirement 3: Audit Logging Integration

**User Story:** As a compliance officer, I want all security-relevant events to be recorded in a tamper-evident audit log, so that I can verify system behavior and detect unauthorized access attempts.

#### Acceptance Criteria

1. WHEN the Orchestrator launches a Workload, THE Audit_Logger SHALL record the launch event with timestamp, workload identifier, and isolation configuration
2. WHEN a Workload accesses a RedactedSecret, THE Audit_Logger SHALL record the access event with timestamp, workload identifier, and secret type
3. WHEN a Policy_Violation occurs, THE Audit_Logger SHALL record the violation with timestamp, workload identifier, violation type, and context
4. WHEN the Orchestrator shuts down a Workload, THE Audit_Logger SHALL record the shutdown event with timestamp, workload identifier, and exit status
5. THE Audit_Logger SHALL use BLAKE3 hash chaining to link each log entry to the previous entry
6. THE Audit_Logger SHALL persist audit logs to durable storage before acknowledging the logged event
7. THE Audit_Logger SHALL provide a verification method that validates the hash chain integrity
8. WHEN the Audit_Logger detects a broken hash chain, THE Audit_Logger SHALL raise a critical security alert

### Requirement 4: Configuration Integration

**User Story:** As a system administrator, I want to configure sandbox isolation settings declaratively via daemon.toml, so that I can version-control security policies and deploy them consistently across nodes.

#### Acceptance Criteria

1. THE Daemon_Config SHALL include a sandbox section for isolation configuration
2. WHERE sandbox isolation is enabled, THE Daemon_Config SHALL specify the allowed syscall list
3. WHERE sandbox isolation is enabled, THE Daemon_Config SHALL specify the allowed filesystem paths
4. WHERE sandbox isolation is enabled, THE Daemon_Config SHALL specify the namespace isolation modes
5. WHERE sandbox isolation is enabled, THE Daemon_Config SHALL specify the capability drop list
6. THE Daemon_Config SHALL include an audit section for audit logging configuration
7. WHERE audit logging is enabled, THE Daemon_Config SHALL specify the audit log file path
8. WHERE audit logging is enabled, THE Daemon_Config SHALL specify the log rotation policy
9. THE Orchestrator SHALL validate the Daemon_Config sandbox section at startup
10. IF the Daemon_Config contains invalid sandbox configuration, THEN THE Orchestrator SHALL fail to start and log a descriptive error

### Requirement 5: MicroVM Lifecycle Integration

**User Story:** As a system architect, I want sandbox isolation to integrate seamlessly with the existing KVM MicroVM lifecycle, so that isolation is applied before MicroVM launch without breaking existing functionality.

#### Acceptance Criteria

1. WHEN the Orchestrator receives a MicroVM launch request, THE Sandbox_Manager SHALL apply process isolation before invoking the Hypervisor
2. WHEN the Sandbox_Manager applies isolation, THE Orchestrator SHALL pass the isolated process context to the Hypervisor launch method
3. WHEN a MicroVM is running, THE Sandbox_Manager SHALL maintain isolation boundaries throughout the MicroVM lifecycle
4. WHEN the Orchestrator shuts down a MicroVM, THE Sandbox_Manager SHALL clean up isolation resources after the Hypervisor shutdown completes
5. THE Sandbox_Manager SHALL preserve existing MicroVM vsock communication channels
6. THE Sandbox_Manager SHALL preserve existing MicroVM TEE attestation flows
7. WHEN the Orchestrator runs in userspace development mode, THE Sandbox_Manager SHALL gracefully degrade isolation features that require kernel support
8. THE Sandbox_Manager SHALL not increase MicroVM launch latency by more than 10 milliseconds

### Requirement 6: Credential Leak Detection

**User Story:** As a security engineer, I want workload outputs to be scanned for credential leaks, so that accidentally exposed secrets can be detected and redacted before they leave the system.

#### Acceptance Criteria

1. WHEN a Workload produces output, THE Leak_Scanner SHALL scan the output for URL patterns containing credentials
2. WHEN a Workload produces output, THE Leak_Scanner SHALL scan the output for private key patterns
3. WHEN a Workload produces output, THE Leak_Scanner SHALL scan the output for API token patterns
4. IF the Leak_Scanner detects a credential leak, THEN THE Leak_Scanner SHALL redact the credential from the output
5. IF the Leak_Scanner detects a credential leak, THEN THE Audit_Logger SHALL record a leak detection event
6. WHERE leak detection is enabled, THE Daemon_Config SHALL specify the credential pattern definitions
7. THE Leak_Scanner SHALL complete scanning within 5 milliseconds per kilobyte of output
8. THE Leak_Scanner SHALL support custom credential patterns defined in Daemon_Config

### Requirement 7: Performance and Overhead

**User Story:** As a performance engineer, I want sandbox isolation to have minimal performance overhead, so that workload throughput and latency remain within acceptable bounds.

#### Acceptance Criteria

1. THE Sandbox_Manager SHALL complete isolation setup within 10 milliseconds per Workload launch
2. THE Seccomp_Filter SHALL add no more than 50 nanoseconds per syscall overhead
3. THE Audit_Logger SHALL complete log writes asynchronously without blocking Workload execution
4. THE Leak_Scanner SHALL process output streams with no more than 5 milliseconds overhead per kilobyte
5. THE Secret_Store SHALL add no more than 10 nanoseconds per secret access operation
6. WHEN the Orchestrator launches 100 concurrent Workloads, THE Sandbox_Manager SHALL maintain isolation setup latency within 10 milliseconds per Workload
7. THE Sandbox_Manager SHALL use no more than 10 megabytes of memory overhead per isolated Workload
8. THE Audit_Logger SHALL use no more than 5 megabytes of memory for in-flight log buffers

### Requirement 8: Error Handling and Graceful Degradation

**User Story:** As a reliability engineer, I want sandbox isolation to degrade gracefully when kernel features are unavailable, so that the system remains operational in diverse deployment environments.

#### Acceptance Criteria

1. IF Landlock_LSM is unavailable, THEN THE Sandbox_Manager SHALL log a warning and continue with remaining isolation layers
2. IF Seccomp_Filter cannot be applied, THEN THE Sandbox_Manager SHALL log an error and fail the Workload launch
3. IF Namespace creation fails, THEN THE Sandbox_Manager SHALL log an error and fail the Workload launch
4. IF Capability dropping fails, THEN THE Sandbox_Manager SHALL log a warning and continue with remaining isolation layers
5. IF the Audit_Logger cannot write to disk, THEN THE Audit_Logger SHALL buffer logs in memory and retry with exponential backoff
6. IF the Audit_Logger memory buffer is full, THEN THE Audit_Logger SHALL block new Workload launches until buffer space is available
7. WHEN the Orchestrator runs in userspace development mode, THE Sandbox_Manager SHALL skip kernel-dependent isolation features
8. THE Orchestrator SHALL expose a health check endpoint that reports the status of each isolation layer

### Requirement 9: TEE Integration Compatibility

**User Story:** As a cryptography engineer, I want sandbox isolation to be compatible with TEE attestation flows, so that hardware-encrypted workloads can still obtain attestation reports while running under isolation.

#### Acceptance Criteria

1. WHEN a Workload requests TEE attestation, THE Sandbox_Manager SHALL allow the attestation syscalls through the Seccomp_Filter
2. WHEN a Workload requests TEE attestation, THE Sandbox_Manager SHALL allow access to TEE device files through Landlock_LSM
3. THE Secret_Store SHALL protect Attestation_Keys used in TEE remote attestation
4. WHEN a TEE attestation succeeds, THE Audit_Logger SHALL record the attestation event with the attestation report hash
5. WHEN a TEE attestation fails, THE Audit_Logger SHALL record the failure with error details
6. THE Sandbox_Manager SHALL preserve existing TEE attestation API surface
7. THE Sandbox_Manager SHALL not interfere with SEV-SNP or TDX attestation flows
8. THE Sandbox_Manager SHALL allow SGX enclave creation syscalls when SGX is enabled

### Requirement 10: Monitoring and Observability

**User Story:** As a site reliability engineer, I want to monitor sandbox isolation metrics and events, so that I can detect anomalies and troubleshoot isolation failures.

#### Acceptance Criteria

1. THE Sandbox_Manager SHALL expose a metric for total Workloads launched with isolation
2. THE Sandbox_Manager SHALL expose a metric for isolation setup latency percentiles
3. THE Sandbox_Manager SHALL expose a metric for Policy_Violations per Workload
4. THE Audit_Logger SHALL expose a metric for total audit events logged
5. THE Audit_Logger SHALL expose a metric for audit log write latency percentiles
6. THE Leak_Scanner SHALL expose a metric for total credential leaks detected
7. THE Secret_Store SHALL expose a metric for total secret access operations
8. THE Orchestrator SHALL expose all sandbox metrics via a Prometheus-compatible endpoint
9. WHEN a Policy_Violation occurs, THE Sandbox_Manager SHALL emit a structured log event with violation details
10. WHEN the Audit_Logger detects a hash chain integrity failure, THE Audit_Logger SHALL emit a critical alert event

