# Security model

Each endpoint has a trusted SSH host key, a receipt signing key, a locally
provisioned signed policy and its offline authority public key, and a replay database. An operator has an SSH transport
credential and a separate Ed25519 artifact signing key. Approvers sign
decisions with independently enrolled Ed25519 keys.

## Trust and authorization

- The client verifies the agent's enrolled SSH host key on both the direct and
  provider routes. The agent authenticates SSH clients by enrolled public key.
  A stream provider transports encrypted SSH bytes. It can observe timing and
  traffic volume and can delay or drop the connection.
- First-time transport enrollment uses a ten-minute, 256-bit one-time
  invitation over a Noise `XXpsk3` channel. The invitation is delivered out of
  band, and its SHA-256 identifier is stored with the enrolled SSH client key
  in one SQLite transaction. Pairing does not enroll operator or approver
  signing keys and does not change endpoint policy.
- An execution proposal binds the endpoint, operation, effective executable,
  arguments, expiry,
  policy digest, and request ID. The agent checks the currently loaded
  endpoint policy and requires a quorum of distinct eligible approval keys
  over the exact signed proposal. A supplied signed rejection denies the
  batch. Approval distribution must account for a party withholding a
  rejection.
- The agent and operator tools verify the signed policy body against an
  independently provisioned Ed25519 authority public key. The authority
  private key remains offline. The agent persists the authority fingerprint
  with the policy epoch and digest, so changing authority requires a higher
  policy epoch. Policy expiry and persisted state reject stale policy against
  current state; they cannot detect an administrator restoring both a stale
  policy and stale database.
- Endpoint administrators control local policy installation, key enrollment
  and rotation, and the integrity of the agent's files. The endpoint OS, the
  enrolled operator and approver private keys, and the release verification
  key are trust anchors. Keep the endpoint clock synchronized for expiry
  checks.
- Operators can list and revoke enrolled transport keys by SSH fingerprint.
  Static client keys remain controlled by their configured public-key file.
  Rotating the agent host or receipt key requires authenticated distribution
  of the new public identities while preserving the endpoint's replay state.
- The SQLite database reserves a proposal ID before execution. A duplicate
  with matching valid authorization can receive the existing receipt. A
  reservation left by a crash has an indeterminate outcome. Receipt
  lookup has a separate, read-only SSH operation with a fresh operator
  signature challenge. Preserve current state during backup and restore, or
  re-enroll under a fresh identity when recovery cannot establish freshness.

## Receipt auditing

The current receipt representation and audited SSH response are transitional
pre-v1 formats. The audited response contains a receipt-key-signed link to the
receipt digest, endpoint, sequence, and prior link digest. Both are committed
with the request result in the same SQLite transaction. These formats may be
changed together before product v1. The agent exports links and receipts as an
audit bundle. Operators retain a signed link checkpoint outside the endpoint
and use `shellless audit-verify` to detect gaps against that checkpoint. This
detects rollback or truncation at or before the retained checkpoint; it cannot
detect events omitted after the latest independently retained checkpoint.
Existing records must remain verifiable or be explicitly retired through a
documented, deliberate state migration; changing the wire format must not
silently reset the sequence or replay protections.

## Execution profiles

The built-in uptime operation reads a fixed procfs path in the agent process.
Policy can also define a `readonly-command` operation with a policy-selected
absolute executable, an exact argument vector, explicit read-only path
mounts, a timeout up to 300 seconds, and a separate stdout/stderr limit up to
16 KiB. A two-approver policy exception may select another valid executable
and argv; inspection shows the effective executable and exact arguments. The
command runs without a shell, environment, network, writeable host
filesystem, capabilities, or subprocess creation. Bubblewrap and the syscall
filter are required; inability to establish confinement fails closed. The
policy digest binds all of these settings, and the signed proposal and
approvals bind that digest. Supply the signed policy and its trusted authority
key to `shellless inspect` to show the effective operation settings before
approval.

An operation marked `approval_override` requires a quorum of at least two
distinct approver keys. If `argument_overrides` or `executable_overrides` is
omitted from the signed policy, any bounded argument vector or valid
executable path may be proposed; the approvers authorize those exact values.
If either field is present, only its listed alternatives are available.
Inspection marks each value that differs from the default. The operation's
read-only paths, runtime profile and limits remain policy-bound; the agent
continues enforcing filesystem, network, privilege, subprocess, output, and
duration constraints regardless of the approved command. The optional
monitor opens a PTY for fixed read-only htop arguments, with a time limit,
terminal output limit, separate PID and network namespaces, and a seccomp
allowlist. It sees its namespace process list and selected host aggregate
metrics. The signed receipt commits to terminal output and the outcome.
Review raw terminal output separately if an operator retained it.

The supported request surface consists of the Shellless SSH subsystems.
Native SSH shell, exec, environment, forwarding and X11 requests are denied.
An agent host must protect its configuration and state from the local
workloads it supervises. Package signature verification must use a separately
obtained release verification key.
