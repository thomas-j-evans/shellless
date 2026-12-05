# Shellless

Shellless is a Go client and standalone Linux agent for approved remote
administration over SSH.

The Linux agent supports an approved uptime diagnostic and an optional
confined, read-only htop session. Both use signed requests, independent
approvals, durable replay protection, and verified receipts.

## Build signed Linux artifacts

From the repository root, run the release build with a separately provisioned
OpenSSH signing key and a new output directory. Build hosts need Go, OpenSSH
`ssh-keygen`, and `readelf`.

```sh
scripts/release-linux amd64 v0.1.0 /secure/path/to/release-key dist-amd64
```

Use `arm64` for Linux ARM64. Each executable has a detached `.sig`. The
signed manifest binds the selected version and architecture to the binary
filenames, hashes, and third-party notice archive.

Obtain the release public key independently and place it in an OpenSSH allowed
signers file under the principal `shellless-release`. On a Linux host with a
trusted `ssh-keygen` and a trusted copy of the verification script, verify the complete download against the version you
selected before copying or running the executables:

```sh
scripts/verify-linux amd64 v0.1.0 allowed_signers dist-amd64
```

The validation workflow signs its trial packages with throwaway keys, tests
them on native Ubuntu 24.04 runners, and attaches each tested package to the
successful run. Authenticate the run and commit, then verify the downloaded
candidate as `v0.0.0-ci` with its test allowed signers file and compare its
hashes with the corresponding job summary. Copy the two executables and the
notices archive into a fresh directory and sign those exact bytes on a trusted
machine:

```sh
scripts/sign-linux amd64 v0.1.0 /secure/path/to/release-key unsigned-amd64
```

Use a dedicated signing key kept outside the repository and CI. An SSH-agent-
backed public key path also works. Distribute the production allowed signers
file through a separately authenticated channel.

The binaries use the Linux kernel and have no dynamic loader or shared-library
dependencies. Signature verification uses a trusted verifier on the target.
The agent does not need `sshd`.

See the [Linux deployment guide](docs/deploy-linux.md) for service setup,
upgrades, revocation, and recovery. The [security model](docs/security-model.md)
describes the trust assumptions and execution limits.

## Try the authenticated probe

Provision separate OpenSSH Ed25519 keys for the agent and client. On the client,
create an SSH `known_hosts` entry from the agent's trusted public key, using
`[127.0.0.1]:2222` as the host for this local example.

```sh
./shellless-agent-linux-amd64 -host-key ./host-key -client-key ./client-key.pub
./shellless-linux-amd64 -identity ./client-key -known-hosts ./known_hosts
```

## Prepare an offline approval

The operator and approver use distinct Ed25519 keys and a trusted copy of the
endpoint's policy. The policy lists operations, exact argument vectors, eligible
operator and approver IDs, and the quorum for each operation. Artifact signing
keys should be provisioned separately from SSH transport keys.

```sh
./shellless-linux-amd64 propose -policy policy.json -key operator-key \
  -operator alice uptime > proposal.json
./shellless-linux-amd64 inspect proposal.json
./shellless-linux-amd64 approve -policy policy.json -key approver-key \
  -approver bob -digest INSPECTED_DIGEST proposal.json > approval.json
```

Use `reject` with the same arguments to sign a rejection. The digest argument
binds the decision to the inspected proposal, even if the file changes after
inspection.

## Submit the approved diagnostic

Initialize the agent database once in a private directory, then use that
database on every start. Configure the agent with the trusted endpoint policy
and a dedicated Ed25519 receipt key.

```sh
./shellless-agent-linux-amd64 -init-state -state state.db \
  -policy policy.json -receipt-key receipt-key
./shellless-agent-linux-amd64 -state state.db -policy policy.json \
  -receipt-key receipt-key -host-key host-key -client-key client-key.pub
./shellless-linux-amd64 submit -identity client-key -known-hosts known_hosts \
  -receipt-key receipt-key.pub proposal.json approval.json
```

The client verifies the signed receipt and its output hashes before printing
the response as JSON. Repeating the same submission while its proposal and
policy are still valid returns the stored receipt.
To retrieve a receipt after the proposal expires, use the original proposal
and its operator signing key. The key must still be enrolled in the current
endpoint policy. The lookup verifies a fresh proof of possession and cannot
reserve or execute an operation.

```sh
./shellless-linux-amd64 receipt -identity client-key -known-hosts known_hosts \
  -receipt-key receipt-key.pub -key operator-key proposal.json
```

For a monitor session, lookup returns the signed receipt only.
If the agent reserved the request and stopped before recording its outcome,
the same request cannot run again. Keep the current database with the enrolled
agent. Restoring stale state can discard replay and policy history.

The current operation is `uptime` with an empty argument list. It reads
`/proc/uptime` directly and returns the kernel's uptime and idle-time values
in seconds. The [smoke check](scripts/check-diagnostic) exercises approval,
rejection, and restart recovery using built Linux executables.

## Connect through an external stream provider

Set `-stream` to an absolute executable path and repeat `-stream-arg` for
each literal argument. The executable carries the SSH stream on stdin and
stdout and can send diagnostics to stderr. `-address` still identifies the
agent in `known_hosts`. The provider receives only the arguments you specify.

For example, if a local connector forwards port 4400 to the agent enrolled as
`private-agent.example:2222`, use:

```sh
./shellless-linux-amd64 submit -identity client-key -known-hosts known_hosts \
  -receipt-key receipt-key.pub -address private-agent.example:2222 \
  -stream /usr/bin/socat -stream-arg=- -stream-arg=TCP:127.0.0.1:4400 \
  proposal.json approval.json
```

Use a provider that can run in the foreground. Shellless closes its pipes and
terminates the provider process when the SSH connection ends.

## Validate on an empty Linux filesystem

On a Linux test host with Docker access, run the clean-runtime check against
the binaries for the host's CPU architecture. The test host supplies
`ssh-keygen` for independent signature verification and Python for fixtures.
The scratch container runs both Shellless binaries as an unprivileged user
with no SSH server, language runtime, or application libraries.

```sh
scripts/check-clean-linux dist-amd64/shellless-linux-amd64 \
  dist-amd64/shellless-agent-linux-amd64 allowed_signers
```

## Enable the confined monitor

The optional monitor profile uses the host's `/usr/bin/bwrap` and
`/usr/bin/htop` with `--readonly` support. On the tested Ubuntu 24.04 host,
Bubblewrap also requires permission to create user, PID, and network namespaces.
Run the agent as an unprivileged service account. Add an `htop` operation with
empty arguments and an explicit approval quorum to the endpoint policy, then
start the agent with `-enable-monitor`.

Propose and approve `htop` in the same way as `uptime`. Open it from a local
interactive terminal:

```sh
./shellless-linux-amd64 monitor -identity client-key -known-hosts known_hosts \
  -receipt-key receipt-key.pub proposal.json approval.json
```

The profile displays selected host aggregate CPU, memory, load, and uptime
data. Its process list is scoped to the monitor's PID namespace. A seccomp
allowlist blocks process creation, process signals, priority changes, and
network sockets. The session ends at the earliest of client disconnect,
the request or policy expiry, or 60 seconds. The signed receipt reports the
outcome and digests the terminal output sent by the agent. A retry can return
the stored receipt while the proposal remains valid. Terminal output itself
is not retained in the agent database.

Run `scripts/check-monitor` on a provisioned Linux test host to check local
confinement. Set `SHELLLESS_CHECK_MONITOR=1` when running
`scripts/check-diagnostic` to include the interactive SSH workflow.
