# Security model

Each endpoint has a trusted SSH host key, a receipt signing key, a locally
provisioned policy, and a replay database. An operator has an SSH transport
credential and a separate Ed25519 artifact signing key. Approvers sign
decisions with independently enrolled Ed25519 keys.

## Trust and authorization

- The client verifies the agent's enrolled SSH host key on both the direct and
  provider routes. The agent authenticates SSH clients by enrolled public key.
  A stream provider transports encrypted SSH bytes. It can observe timing and
  traffic volume and can delay or drop the connection.
- An execution proposal binds the endpoint, operation, arguments, expiry,
  policy digest, and request ID. The agent checks the currently loaded
  endpoint policy and requires a quorum of distinct eligible approval keys
  over the exact signed proposal. A supplied signed rejection denies the
  batch. Approval distribution must account for a party withholding a
  rejection.
- Endpoint administrators control local endpoint policy, key enrollment and
  rotation, and the integrity of the agent's files. The endpoint OS, the
  enrolled operator and approver private keys, and the release verification
  key are trust anchors. Keep the endpoint clock synchronized for expiry
  checks.
- The SQLite database reserves a proposal ID before execution. A duplicate
  with matching valid authorization can receive the existing receipt. A
  reservation left by a crash has an indeterminate outcome. Receipt
  lookup has a separate, read-only SSH operation with a fresh operator
  signature challenge. Preserve current state during backup and restore, or
  re-enroll under a fresh identity when recovery cannot establish freshness.

## Execution profiles

The uptime operation reads a fixed procfs path in the agent process. The
optional monitor opens a PTY for fixed read-only htop arguments, with a time
limit, terminal output limit, separate PID and network namespaces, and a
seccomp allowlist. The monitor sees its namespace process list and selected
host aggregate metrics. The signed receipt commits to terminal output and the
outcome. Review raw terminal output separately if an operator retained it.

The supported request surface consists of the Shellless SSH subsystems.
Native SSH shell, exec, environment, forwarding and X11 requests are denied.
An agent host must protect its configuration and state from the local
workloads it supervises. Package signature verification must use a separately
obtained release verification key.
