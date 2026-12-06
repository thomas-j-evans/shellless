# Shellless implementation plan for Luna

Use [the roadmap](roadmap.md) as the scope and [the security model](security-model.md) as the baseline. Work through the milestones in order on a feature branch. Keep each milestone reviewable and update the roadmap with links to implementation and validation evidence. Shellless is pre-v1: wire formats, policies, state, CLI, and workflows may change incompatibly before v1. Coordinate client and agent changes and document any migration needed for data or trust that must survive; never weaken replay protection or silently discard security state. Treat existing transport and foreground workflows as compatibility checks, not a promise that their interfaces cannot change.

## 1. Specify the trust boundaries

Record how endpoint identity, transport credentials, operator and approver keys, receipt keys, and policy authority relate. Define approval precedence and distinguish policy exceptions from runtime constraints. Document protocol compatibility, state migration, rollback behavior, and what each supported transport exposes. Make these decisions before changing the wire protocol or persisting new trust data.

**Done when** the design specifies which keys authorize each action, how old clients and state are handled, and which failures must stop enrollment or execution.

**Status** Completed in [trust boundaries and compatibility decisions](trust-boundaries.md) and [the enrollment protocol design](enrollment-design.md). Offline policy signing is now implemented in milestone 3; remote distribution and freshness proofs remain deferred.

## 2. Embed Tailcat

Add Tailcat adapters on both sides of the existing SSH stream boundary. Keep SSH host and client authentication, approval verification, and replay state shared across transports. Define explicit endpoint configuration and keep Tailcat addresses out of logs and tracked examples. Pin the dependency and include its notices in release artifacts.

**Status** Implemented in `internal/transport/tailcat.go`; both client and agent have Tailcat flags and the dependency is pinned. `go test ./internal/transport ./cmd/shellless-agent` passes, including a Tailcat-backed SSH probe, direct TCP coverage, and an external stream-provider coverage. The service unit supports Tailcat address-file output and defaults to loopback for TCP. Two-clean-machine authentication, private-overlay validation, and relay fallback remain open, so this milestone is not complete.

**Done when** two clean machines can authenticate using only the Shellless binaries over embedded Tailcat. Demonstrate direct TCP over a private overlay and the existing external provider as compatibility checks. Document listener exposure and validate relay fallback before claiming support for restricted networks.

## 3. Automate enrollment and key lifecycle

Generate private keys where they are used. Exchange public enrollment data through an authenticated, encrypted pairing flow. Use a high entropy single use invitation or a reviewed password authenticated key exchange for short human codes. Bind pairing to the intended endpoint and keys, expire and consume invitations, and persist enrollment atomically. Provide a manual recovery path. Define a policy signing authority, policy freshness checks, and rotation and revocation procedures. Keep hardware backed signing and MFA as separately tracked integrations.

**Status** The pairing flow is implemented in `internal/enrollment`; `shellless enroll` creates a client identity bundle, `shellless-agent -init-keys` creates agent keys, and SQLite atomically consumes invitations with enrolled client keys. The agent can list and revoke enrolled clients. Endpoint policies are signed offline with a separate Ed25519 authority key; agent and operator tools verify the signature, expiry, persisted epoch, and authority fingerprint. Policy-authority rotation is accepted only with a higher epoch; migration and rotation rejection are covered by state tests. `audit-verify` accepts sequence-scoped receipt-key transitions so existing chains and checkpoints remain verifiable across receipt-key rotation. Host-key overlap is documented and covered by a known_hosts test; an end-to-end workstation rotation and recovery rehearsal remain open. A prior third-party review found old `flynn/noise` nonce issues fixed before pinned v1.1.0; independent review of Shellless's current protocol configuration and usage remains open. See [the enrollment protocol design](enrollment-design.md).

**Done when** a fresh client and agent can pair and verify host and receipt identities. Exercise expired and reused invitations, interrupted pairing, key rotation, stale policy, and recovery without replaying prior requests.

## 4. Expand policy governed administration

Start with a bounded read only diagnostic for the Bazzite update issue as the first end to end use case. Specify how policy can authorize additional structured administrative operations and define exceptions with a designated approval quorum. Bind approval to the effective executable, arguments, endpoint, policy revision, and runtime profile. Preserve independent approvers, durable replay protection, and explicit process invocation. Keep filesystem, network, privilege, subprocess, output, and duration limits enforced by the agent. Extend interactive profiles only after validating confinement for each supported profile.

**Status** A policy-defined `readonly-command` execution profile is implemented in `internal/execution`. Signed policy binds the absolute executable, default argv, explicitly enumerated alternate argv vectors, read-only path mounts, timeout, and output cap; `shellless inspect -policy -policy-authority-key` displays the effective settings and marks an argument override. Executables are selected by policy and may live outside `/usr`; the agent mounts an external executable file read-only at its declared path. Only policy-listed alternate vectors can use the approval override, which requires at least two independent approvers. The end-to-end diagnostic test exercises that override through SSH and Bubblewrap with a dynamically linked command outside `/usr`. The profile denies network, filesystem writes, privilege, and subprocess creation. The Bazzite update diagnostic is deferred: neither the transcript nor repository captures the specific failure or establishes which service interfaces and evidence are safe to expose. Reopen that item after obtaining the exact error and a target-side read-only diagnostic candidate. Target-side confinement validation remains outstanding.

**Done when** a target-validated diagnostic can be authorized through policy, an eligible quorum can approve a policy-defined exception, and changed requests, insufficient quorum, and attempts to exceed runtime limits fail closed. Existing uptime and monitor workflows remain usable.

## 5. Make the agent lifecycle reversible

Build on the existing systemd unit and foreground workflow. Provide documented install, enable, upgrade, disable, and uninstall procedures with explicit retention choices for identity, policy, and replay state. Exercise these on the existing Ubuntu baseline and the Bazzite test workstation. Obtain the workstation owner's approval before live changes.

**Done when** service availability survives a reboot, an upgrade preserves enrollment and replay state, and removal leaves no running service or listener. Document how to retire trust when enrollment state is purged.

**Status** Install, upgrade, recovery, disable, uninstall, and retention procedures are documented in [the Linux deployment guide](deploy-linux.md). The disposable Ubuntu systemd workflow automates enable, restart/replay recovery, atomic binary replacement, revocation, disable, and service/listener/state removal checks; a real reboot is not exercised by CI. The Bazzite service installation, reboot, upgrade, and removal run is not complete because the workstation has not been available to this agent. Resume with the workstation owner and record the observed service, listener, and retained state after each step.

## 6. Add independent auditing and operator workflows

Extend signed receipts with a durable sequence and verifiable checkpoints. Define how operators and auditors retain records independently and detect gaps. Add endpoint selection, proposal review, approval and rejection, and receipt lookup to the operator workflow before building a dashboard. Scope any dashboard or API to the same authorization rules. Track aliases, local history, and local composition as usability work.

**Status** Signed v1 receipts remain unchanged; finalization now atomically stores a signed sequence/hash link with each new result. The agent can export a receipt/link bundle, and `shellless audit-checkpoint` plus `shellless audit-verify` retain an independent checkpoint and detect missing records relative to it. The full local diagnostic workflow verifies this behavior, including rejection of a bundle that does not reach the retained checkpoint. Proposal inspection, file-based approval/rejection, submission, audited receipt lookup, and monitor output are available. Independent retention is documented in [the audit guide](auditing.md). A centralized audit sink remains deferred until a retention owner and service are selected. Endpoint selection, interactive pending approval, and a dashboard or API remain separate product work.

**Done when** an independent verifier can validate exported receipts and detect a missing record relative to an independently retained checkpoint. An approver can inspect the exact request and an operator can retrieve the outcome through the supported workflow.

## 7. Close the release gate and record deferred decisions

Run the full lifecycle on supported systems and record results for enrollment, all supported transports, approval and rejection, reboot, revocation, upgrade, recovery, and removal. Verify release artifacts using an independently trusted key and record the security review and support matrix.

Keep broker registration, discovery, heartbeats, offline queues, and cancellation behind an explicit asynchronous delivery decision. If selected, first specify the encrypted envelope, freshness and replay rules, retention, and metadata exposure. Track automatic route selection, dedicated overlay adapters, richer administrative roles, and any rename as separate product decisions. For each roadmap gap, record either completion evidence or a deferral with its dependency and a condition for reopening it.

**Status** The full `go test -race ./...` suite passes, including loopback enrollment and transport tests when run with socket access. The signed-policy diagnostic workflow and `scripts/check-clean-linux` scratch-container workflow also pass. The scratch check was run with statically linked release-style binaries and a temporary test signing key; this validates unprivileged execution from a minimal image, not release provenance. Policy-authority rotation now persists the authority fingerprint and requires a higher epoch; audit verification now accepts trusted receipt-key transitions, but host-key rotation, target-side rotation rehearsal, and operational recovery remain open. The release gate remains open: cross-machine Tailcat with relay fallback, the Bazzite diagnostic and lifecycle, host-key rotation and recovery, an independent Noise implementation review, and verification by an independently trusted release key remain outstanding. The available workspace is not booted with systemd and has no usable sudo, so the host lifecycle workflow cannot run here. These items are recorded as deferred or unvalidated in [the roadmap](roadmap.md) with their reopen conditions; they must not be represented as production validation.
