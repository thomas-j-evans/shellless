# Trust boundaries and compatibility decisions

This document records the current Shellless trust model and the constraints for
the Luna roadmap work. Shellless is pre-v1. Protocol labels such as `v1` and
`v2` describe current wire variants; they do not promise product compatibility
before the first stable release. Client, agent, wire, policy, CLI, and workflow
interfaces may change together when needed.

## Authorities and keys

| Key or authority | Holder | Authorizes |
| --- | --- | --- |
| SSH host key | Agent | Authenticates the agent transport endpoint to a client. It does not authorize operations. |
| SSH client key | Client | Authenticates a transport client to the agent. It does not authorize operations. |
| Enrollment invitation | Agent and intended client | Authorizes one transport-key pairing before expiry. It does not authorize an operation or policy update. |
| Operator Ed25519 key | Operator client | Signs an exact, scoped proposal. |
| Approver Ed25519 key | Approver client | Signs approval or rejection of one proposal. An operator cannot approve its own proposal. |
| Policy authority Ed25519 key | Offline policy signer and agent/operator trust store | Signs the exact endpoint policy body. The private key stays offline; policy expiry and persisted epochs enforce local freshness/rollback checks. |
| Receipt Ed25519 key | Agent | Signs execution outcome and output digests. It does not establish policy authority. |
| Endpoint policy | Agent configuration | Defines enrolled operators, approvers, operations, default executables and arguments, approval-authorized alternatives, quorum, epoch, and expiry. Its signature is checked against the separately provisioned policy authority key. |
| Release verification key | Maintainer/client operator | Establishes which signed binaries are accepted. It must be obtained independently of the release artifact. |

Private keys stay with their respective actors. Transport authentication and
operation authorization are separate checks. A valid SSH connection grants no
execution authority. A valid operator proposal also requires the policy's
approval quorum. Any signed rejection in the submitted decision set rejects
the submission. A policy operation may mark an explicit approval override,
which requires at least two independent approvers and remains bound to the
policy digest and exact proposal. If the signed policy omits
`argument_overrides` or `executable_overrides`, approvers may authorize any
bounded argument vector or valid executable path; if either list is present,
only those alternatives are allowed. The operation's read-only paths, runtime
profile, and limits remain fixed, and the agent enforces the runtime safety
boundary regardless of which command is approved.

## Transport and confidentiality

The client and agent establish SSH directly over a `net.Conn`. Direct TCP and
the configured stream provider both carry that same SSH connection. The
provider can observe its own peer metadata, timing, traffic volume, and
availability, and can delay or drop bytes. It cannot read or alter authenticated
SSH payloads without detection. The current provider interface does not define
store-and-forward behavior.

Tailcat integration must preserve the SSH client-agent boundary. Tailcat
addresses are routing capabilities and are not endpoint identities. Switching
transport must not change the host key, policy scope, request identity, or
replay database. Direct TCP binds as configured by the agent. The deployment
default is loopback; external reachability is a deployment choice. Tailcat may
use direct UDP or a relay, so it does not by itself promise strict outbound-only
network behavior.

## State, freshness, and rollback

Agent SQLite state binds the endpoint realm, target, policy epoch, digest, and
policy-authority fingerprint. It reserves proposal IDs before execution. A
stored result may be replayed to the same valid request. A reservation without
a result is indeterminate and must not be re-executed. Restoring stale state can permit replay, so backup and
recovery must preserve the current database or require fresh endpoint identity
and keys.

Policy expiry and proposal expiry are checked against the endpoint clock.
Epoch, digest, and authority-fingerprint checks reject rollback or authority
replacement without an epoch increase against the database currently in use.
Legacy state binds its current verified authority on first signed-policy load.
The design does not provide signed revocation metadata or prove freshness if
an administrator restores both an older policy and stale state.

## Protocol compatibility

The current client and agent use versioned SSH subsystem names. The current
v1-shaped subsystems carry the original request and response shapes; audited
v2-shaped subsystems carry signed chain links separately. These are current
implementation variants, not a product compatibility promise. Either may be
replaced or removed before the first stable product release. Unknown
subsystems and native shell, exec, forwarding, and X11 requests are rejected.
Operation artifacts are signed JSON structures and may also change before
product v1.

Breaking changes need coordinated client and agent updates. Preserve, migrate,
or explicitly retire security-sensitive persisted state; never silently reset
replay protection, trust bindings, or enrollment. If state cannot be migrated
with its request reservations and policy binding intact, the agent must refuse
to start under the old endpoint identity and require deliberate recovery or
fresh enrollment. After product v1, compatibility will follow the support
policy set for that release.

## Fail-closed conditions

The agent must reject execution when identity, host verification, signature,
policy scope or digest, expiry, quorum, replay state, runtime profile, or
resource limits cannot be validated. Invalid or stale policy, duplicate
approval keys, an operator approving their own request, incomplete durable
reservation, and unsupported protocol versions fail closed. Transport loss
before a signed receipt leaves the outcome unknown; clients must use receipt
lookup or investigate the endpoint before submitting a new request.

## Deferred trust decisions

- Define a signed policy authority, update channel, freshness proof, and
  revocation format before enabling remote policy updates.
- Define whether receipt encryption is needed beyond SSH before introducing
  message storage or asynchronous brokers.
- The enrollment exchange, expiry, one-time use, persistence, and recovery
  rules are implemented as described in [enrollment-design.md](enrollment-design.md).
  The Noise dependency and protocol still require independent security review.
- Define execution profiles as explicit capabilities. Approval can authorize a
  request within those capabilities but cannot grant the agent new ambient
  privileges.
- Treat a broker as an untrusted reachability service. A future asynchronous
  broker requires a separately versioned encrypted envelope, metadata policy,
  expiry, replay rules, and independent audit retention.
