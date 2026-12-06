# Roadmap

This roadmap captures the next product goals for Shellless. The test workstation
workflow is temporary; packaging and enrollment should become deliberate,
reviewable parts of the product.

The product is pre-v1. Interfaces and stored formats may be replaced before
the first stable v1 release, with coordinated client and agent changes when
needed. Security-sensitive state must be deliberately migrated or retired;
never silently reset replay protection, trust bindings, or enrollment.

## 1. Embed Tailcat transport

Transport implementation is in progress on the Luna branch. The client and agent now
embed pinned Tailcat, and enrollment plus SSH pass in separate containers on a
shared-bridge direct route and on isolated networks forced through DERP. The
test verifies the same replay response across routes and suppresses Tailcat
route logging. [Validation run 47618509315](https://github.com/thomas-j-evans/shellless/actions/runs/47618509315)
passed the release-style AMD64 container check. Cross-machine and private-overlay
checks remain outstanding. See the
[implementation plan](luna-implementation-plan.md) for acceptance evidence.

- Embed Tailcat in both the client and agent so users do not need a separate
  Tailcat installation.
- Keep the transport replaceable, with direct TCP and external stream providers
  still available where useful.
- Define how peers discover and exchange the Tailcat connection address without
  treating the address as the agent's identity.

## 2. Secure agent enrollment

The Luna branch now generates endpoint and client transport keys locally,
pairs over a dedicated Noise PSK exchange, stores single-use invitations and
client keys in SQLite, and creates a client trust bundle. TCP pairing followed
by SSH authentication passes an end-to-end test. Client listing and transport
key revocation are available from the agent CLI. Offline signed policy and
documented lost-response recovery are implemented. Policy-authority rotation
is bound to persisted key identity and requires a policy epoch increase.
Host-key rotation now has a documented staged known_hosts overlap procedure
and a regression test; workstation rehearsal and operational key recovery
remain open. `audit-verify` supports receipt-key rotation through independently
supplied sequence transitions; target-side rotation rehearsal and security
review remain open.
See the
[implementation plan](luna-implementation-plan.md).

- Add an enrollment flow that creates agent and client identities and binds
  them to an endpoint and policy.
- Provide a simple way for the agent to obtain the client's public key and for
  the client to obtain the agent's public host key for `known_hosts`.
- Support a short-lived, one-time enrollment secret that can bootstrap an
  authenticated encrypted exchange of public enrollment data over an
  untrusted transport.
- Keep private keys on the machine that uses them; make revocation and
  re-enrollment explicit.
- Document the trust model and avoid relying on an unauthenticated exchange
  alone to establish identity.

## 3. Make policy and approvals govern execution

Policy-defined read-only commands are implemented with signed policy binding,
explicit executable and argv, a required quorum, and a bounded runtime profile.
A policy may require a two-approver quorum for alternate executable paths and
bounded argv, or narrow each override to explicitly enumerated alternatives.
The agent still enforces the read-only runtime boundary. The system-specific Bazzite
diagnostic and target validation remain open; see the
[implementation plan](luna-implementation-plan.md).

- Remove hard-coded operation restrictions from the agent implementation.
- Let endpoint policy define permitted operations, argument constraints,
  operators, approvers, approval quorum, and expiry.
- Allow policy to require approval for any operation and to define which
  default executable or argument restrictions approvers can override.
- Keep execution structured and auditable; approvals must bind to the exact
  operation, arguments, target, policy version, and expiry.
- Preserve fail-closed behavior when policy or approval requirements are not
  met.

## 4. Minimal, reversible agent lifecycle

The deployment guide documents the reversible service lifecycle. The Ubuntu
systemd validation script covers first-run enrollment, authenticated access
after disabling the invitation listener, restart and replay recovery, atomic
binary replacement, revocation, disable, service removal, and listener/state
cleanup. This passes on native AMD64 and ARM64 runners in [validation run
47608441728](https://github.com/thomas-j-evans/shellless/actions/runs/47608441728).
A real reboot and lifecycle run on the Bazzite workstation remain open.

- Provide a minimal setup that can keep the agent available across reboots,
  with clear user and filesystem permissions.
- Make persistent service installation optional and easy to inspect.
- Provide a matching removal procedure that stops and disables the service,
  removes installed files and configuration as selected by the operator, and
  explains how identity and state data are handled.
- Keep interactive foreground operation available for testing and recovery.

## 5. Validate the full lifecycle

- Exercise enrollment, authenticated connection, policy-approved execution,
  restart recovery, revocation, upgrade, and removal on a test workstation.
- Verify that identity, policy, and replay state survive the intended lifecycle
  and that removal does not leave an active service behind.

## Transcript gap audit

Compared with `ssh-on-a-stick-transcript.md`, the current repository has the
following additional gaps:

- **No persistent endpoint-to-broker control plane.** The agent listens for
  SSH connections; there is no registration, heartbeat, endpoint discovery,
  reconnect/backoff, queued delivery, cancellation, or offline approval flow.
  This was later deferred with the broker, but remains needed if asynchronous
  administration becomes a product goal.
- **Constrained general execution only.** Policy can define explicit
  read-only commands with exact argv, executable, approved path mounts,
  timeout/output limits, and a confined noninteractive profile. Marked policy
  exceptions require two approvers. There is no interactive command profile,
  writable profile, configurable environment, or user-defined sandbox yet.
  The Bazzite update diagnostic is not selected until the workstation error is
  captured and safe evidence identified.
- **No general interactive-process model.** The PTY protocol is dedicated to
  `htop`; there are no policy-bound process sessions, configurable session
  duration, signal rules, environment allowlists, scoped editors, or runtime
  profiles. Interactive shells remain intentionally unsupported.
- **No client-side shell conveniences.** There is no local command history,
  endpoint selection, aliases, local pipeline composition, or separately
  authorized redirection/command graph.
- **Limited identity and policy lifecycle.** SSH transport identities can be
  enrolled with a single-use invitation and client keys can be revoked.
  Policies are signed offline and checked against a separately provisioned
  Ed25519 authority key; epoch, expiry, and persisted authority identity reject
  some stale-policy and same-epoch key replacement cases. Automated signing-key
  provisioning,
  certificate chains, remote policy updates, signed revocation metadata, and
  freshness against restoration of both stale policy and stale state remain
  open. Policy-authority rotation is supported by replacing the offline
  authority and policy together at a higher epoch.
- **Local receipt chain; external sink deferred.** New receipts have a durable,
  signed sequence link. Operators can export and verify the chain against a
  separately retained checkpoint. There is no automatic independent audit
  sink or auditor role; the endpoint can suppress events after the most recent
  independently retained checkpoint.
- **No administrative plane or roles.** There is no dashboard, API, central
  connection administrator, viewer/operator/approver/admin/auditor role model,
  MFA integration, or multi-user session management. CLI approval exists, but
  it uses files and does not provide interactive pending-approval delivery.
- **No generic broker abstraction beyond stream providers.** Direct TCP, an
  explicit stdin/stdout stream provider, and embedded Tailcat are implemented.
  Cross-machine Tailcat and relay fallback still need validation. Native
  Tailnet/Headscale/WireGuard support, asynchronous brokers, transport
  negotiation, and automatic path selection are absent.
- **No confidentiality layer above SSH.** SSH protects the client-agent
  connection, including through a byte-stream provider. Proposals and
  decisions are signed, but there is no independently encrypted application
  envelope or forward-secret application session for store-and-forward
  brokers.
- **Limited production validation scope.** Release validation covers Linux
  builds and selected runtime checks; the documented deployment baseline is
  Ubuntu 24.04. Bazzite and other Atomic/Fedora variants are not yet validated.

## Divergences from the transcript

- The project moved from the original VLAN/bastion idea to a no-mandatory-broker
  client-agent protocol. Tailcat and other connectivity services are meant to
  provide reachability, not authority. This is an intentional architecture
  decision, not an unfinished bastion implementation.
- The transcript's preferred name became **Warrant**, but the repository and
  binary remain **Shellless**. Naming and compatibility are unresolved.
- The transcript described an end-to-end encrypted broker protocol with opaque
  envelopes. The current protocol instead uses end-to-end SSH between client
  and agent, with signed proposal, approval, and receipt artifacts. That is
  sufficient for a live byte-stream provider, but not for a broker that stores
  and forwards messages.
- The transcript proposed broad policy-selected structured processes and
  confinement profiles. The read-only command profile now covers explicit,
  bounded noninteractive operations. Interactive sessions remain limited to
  the fixed htop monitor, and writable profiles remain open product and
  security work.
- The transcript proposed optional direct tailnet and ad hoc Tailcat paths.
  The current implementation embeds Tailcat and supports direct TCP and
  user-specified stream providers. Tailcat route discovery, relay fallback,
  and native Tailnet/Headscale/WireGuard adapters remain open.
- Several transcript security goals remain design requirements rather than
  delivered features: hardware-backed keys, MFA, signed revocation, independent
  audit retention, metadata minimization, and availability across brokers.

## Requirements to preserve from the transcript

- **No shell interpretation.** General execution must pass an explicit
  executable path and argument vector; never build a command string for
  `/bin/sh -c`. Client-side pipelines and redirection must be explicit,
  reviewable operations.
- **Approval is not confinement.** A valid approval records intent, but the
  endpoint still needs runtime controls for filesystem access, subprocesses,
  signals, networking, privilege, output, and duration. Interactive programs
  must be reviewed for shell escapes and other authority beyond their name.
- **Clarify the network promise.** “No public application listener” is a
  different goal from “strict outbound-only networking.” Tailcat may use direct
  UDP paths or DERP relays, and direct tailnet access is also intended to be
  allowed. Specify and validate the required egress behavior and exposure for
  each transport.
- **Keep endpoint identity independent of transport.** Switching between TCP,
  Tailnet, Tailcat, or an optional broker must not change endpoint identity,
  approvals, policy scope, or replay protection.
- **Set a production release gate.** Do not describe a build as production
  ready until the trust model and implementation have had security review,
  release artifacts are independently verifiable, and installation, recovery,
  revocation, upgrade, and removal are validated on supported systems.
- **Keep the broker boundary explicit.** A live connectivity provider may
  forward an encrypted stream. A future store-and-forward broker needs a
  separately specified encrypted envelope, metadata limits, retention policy,
  and independent audit path; it must not gain authority by holding messages.

## Deferred scope and reopen conditions

These items are not complete. The first six are release-validation gates;
the remaining items require an explicit product decision before they become
implementation work. Pre-v1 changes may replace interfaces and stored formats
as needed, with deliberate migration or retirement of security-sensitive
state.

| Gap | Dependency | Reopen when |
| --- | --- | --- |
| Tailcat on separate machines and private overlay | Two clean machines and networks that exercise direct and relayed paths | Both machines run only the Shellless binaries; endpoint authentication succeeds on direct TCP, private overlay, and relay fallback, with exposure and address behavior recorded. The same-host container test covers shared-bridge direct and forced DERP paths but does not satisfy this acceptance. |
| Bazzite update diagnostic and target confinement | Exact update error, workstation access, and a reviewed read-only evidence candidate | The error is captured; the smallest diagnostic is policy-bound; target-side execution proves it cannot write, access the network, elevate, or spawn subprocesses. |
| Bazzite service install, reboot, upgrade, recovery, and removal | Test-workstation owner and a maintenance window | The owner authorizes the run and observed service, listener, identity, policy, replay state, and cleanup results are recorded at each stage. |
| Host-key rotation and lost-key recovery rehearsal | Access to the enrolled test endpoint and an independent trusted channel | A staged overlap, client update, old-key retirement, and recovery from a lost client or host key are completed without accepting an untrusted replacement. |
| Independent enrollment protocol review | Qualified reviewer independent of the implementation | The reviewer assesses the exact release candidate using [the review brief](enrollment-security-review.md); findings, fixes, retests, and accepted residual risks are recorded. |
| Production release-key verification | Production signing key and public-key distribution through a channel independent of the release download | A release candidate is signed on a trusted machine and verified outside CI using a separately obtained fingerprint or allowed-signers file. |
| Remote policy distribution, freshness proofs, and signed revocation metadata | A trust and rollback design that survives stale policy and stale local state together | A product decision selects remote administration; specify authenticated versioning, freshness, rollback, revocation, and recovery before implementation. |
| Store-and-forward broker and asynchronous delivery | Product decision to queue work while endpoints or operators are offline | A use case requires asynchronous delivery and an envelope, replay/freshness rules, metadata limits, retention, cancellation, and independent audit are specified. |
| Independent audit sink | Named retention owner and selected service | An owner accepts retention and access duties and a sink is selected; define outage and tamper-evidence behavior before integration. |
| Interactive or writable execution profiles and general process sessions | Concrete administrative use cases and a confinement review for each profile | A use case cannot be served by a bounded read-only command; define process, filesystem, network, privilege, signal, output, and duration limits and validate them on each target. |
| Administrative plane, richer roles, MFA, and dashboard/API | Product decision on multi-user operations and identity provider | An operator workflow requires centralized access; define role separation, authentication, audit, and authorization boundaries before adding a service. |
| Local history, endpoint selection, aliases, and command composition | Usability requirements and an explicit local-data retention choice | Operators identify a workflow need; define how local history is protected and how composed requests remain individually reviewable and approvable. |
| Hardware-backed keys, native overlay adapters, and automatic route selection | Target hardware or network requirement that embedded Tailcat and current key storage cannot meet | A supported deployment establishes the requirement and a threat-model review selects the adapter or key provider. |
