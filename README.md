# Shellless

Shellless is a Go client and standalone Linux agent for approved remote
administration over SSH.

Shellless is pre-v1 software. Protocol details and workflows may change before
the first stable v1 release.

The Linux agent supports policy-defined, approved read-only commands, a built-in
uptime diagnostic, and an optional confined htop session. Requests use signed
approvals, durable replay protection, and verified receipts.

## Choose a workflow

- **Build and verify a release:** [Build signed Linux artifacts](#build-signed-linux-artifacts)
  covers release signing and verification.
- **Install on Bazzite or a workstation:** [Workstation installation](docs/deploy-workstation.md)
  prepares one verified bootstrap bundle for media or SSH delivery, then creates
  local keys and state, installs a systemd user service, and guides client pairing.
- **Check a basic SSH connection:** [Try the authenticated probe](#try-the-authenticated-probe)
  is a minimal setup using keys provisioned by hand. It is useful for a local
  connection check; it does not enroll a client or set up policy-based approvals.
- **Pair a client for ongoing use:** [Pair a client with a one-time invitation](#pair-a-client-with-a-one-time-invitation)
  creates client transport keys and the trusted host and receipt-key bundle.
- **Install and test the three roles:** [Install and test operator, approver, and host](#install-and-test-operator-approver-and-host)
  explains which binary each role uses and runs the complete local approval flow.
- **Authorize and run an operation:** [Prepare an offline approval](#prepare-an-offline-approval)
  explains policy and signed operator/approver decisions; [Submit the approved
  diagnostic](#submit-the-approved-diagnostic) covers execution and receipt
  retrieval.
- **Review or retain results:** The submission section describes receipt lookup;
  see the [audit guide](docs/auditing.md) for checkpoints and exported receipt
  chains.
- **Choose a connection path:** Use [an external stream provider](#connect-through-an-external-stream-provider)
  or [embedded Tailcat](#connect-through-embedded-tailcat) when direct TCP is
  not the desired path.
- **Run an interactive monitor:** [Enable the confined monitor](#enable-the-confined-monitor)
  describes the optional htop session and its host requirements.

For workstation setup, see the [systemd user service guide](docs/deploy-workstation.md).
For server deployment and service management, see the [Linux deployment guide](docs/deploy-linux.md).
For trust assumptions and execution limits, see the [security model](docs/security-model.md).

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
describes the trust assumptions and execution limits. See
[policy defined commands](docs/policy-operations.md) for the read-only command
profile and approval override fields.

## Try the authenticated probe

This is the smallest manual setup for checking an SSH connection and authenticated
probe. It assumes keys and the `known_hosts` entry have already been provisioned;
it does not establish an endpoint policy, enrollment, or the approval workflow
below. For a paired client, use the one-time invitation workflow instead.

Provision separate OpenSSH Ed25519 keys for the agent and client. On the client,
create an SSH `known_hosts` entry from the agent's trusted public key, using
`[127.0.0.1]:2222` as the host for this local example.

```sh
./shellless-agent-linux-amd64 -host-key ./host-key -client-key ./client-key.pub
./shellless-linux-amd64 -identity ./client-key -known-hosts ./known_hosts
```

## Install and test operator, approver, and host

Shellless has two executables and three roles. The **host** runs
`shellless-agent`; the **operator** and **approver** both use the `shellless`
client. Operator and approver authority comes from separate signing keys named
in the host's signed policy. Keep those private keys with their respective
people or accounts. A client's SSH transport key is a third, separate key and
only authenticates the connection; pairing it does not grant either role.

### Run the complete local test

On a disposable Linux machine, build both programs and run the end-to-end
workflow:

```sh
mkdir -p dist
go build -o dist/shellless ./cmd/shellless
go build -o dist/shellless-agent ./cmd/shellless-agent
scripts/check-diagnostic dist/shellless dist/shellless-agent
```

The test creates temporary host, client, operator, approver, receipt, and
policy-authority keys; signs a short-lived policy; starts a local agent; and
checks the operator proposal, approver inspection and decision, and host
authorization and execution. It also exercises rejection, replay-safe retry,
receipt lookup, audit verification, and a confined read-only command with two
approvals. Temporary state and keys are removed when the script exits. It
requires Linux with `ssh-keygen`, `python3`, `grep`, Bubblewrap, and working
unprivileged user namespaces. A missing kernel or Bubblewrap capability causes
the confined command check to fail; run this on a supported Linux host rather
than macOS or Windows.

This is a local integration test, not a deployment. For an installed
workstation host, follow [Workstation installation](docs/deploy-workstation.md)
to verify and install the agent, pair a client, then use the
[approval workflow](#prepare-an-offline-approval). For a dedicated headless
host, see [Linux deployment](docs/deploy-linux.md). The client binary can be
used by operator and approver accounts, but give each role only its own key
and distribute the signed policy and authority public key to them through a
trusted channel.

## Pair a client with a one-time invitation

The agent can create its SSH host and receipt keys locally:

```sh
./shellless-agent-linux-amd64 -init-keys ./agent-identity
```

Provision an offline policy authority separately from the SSH and receipt keys.
Sign the endpoint policy, then create replay and enrollment state from the
signed policy and receipt key:

```sh
ssh-keygen -q -t ed25519 -N '' -f policy-authority
./shellless-linux-amd64 policy-sign -policy policy-source.json \
  -key policy-authority > policy.json
./shellless-agent-linux-amd64 -init-state -policy policy.json \
  -policy-authority-key policy-authority.pub \
  -receipt-key ./agent-identity/receipt-key -state state.db
```

Run the agent with enrollment enabled and a private file for
the one-time pairing information. The invitation expires after ten minutes;
the state database stores only its hash and the enrolled client public key.
The invitation file is removed when pairing completes or the invitation
expires.

```sh
./shellless-agent-linux-amd64 \
  -host-key ./agent-identity/host-key \
  -receipt-key ./agent-identity/receipt-key \
  -policy policy.json -policy-authority-key policy-authority.pub -state state.db \
  -enable-enrollment -endpoint-id bazzite-test \
  -enrollment-listen 127.0.0.1:2223 \
  -enrollment-info-file ./agent-identity/enrollment-info
```

Set the enrollment listener to an address reachable over a private network for
direct TCP. With embedded Tailcat, use distinct ports for `-listen` and
`-enrollment-listen`, and retrieve the Tailcat route from
`-tailcat-address-file`. Deliver the invitation and route over a separate
authenticated channel.

On the client, pass the invitation token to `enroll`. It generates the SSH
private key on the client and creates a new output directory with that key,
the agent's `known_hosts` entry, and the receipt public key:

```sh
./shellless-linux-amd64 enroll \
  -invitation TOKEN \
  -enrollment-address bazzite-test.example:2223 \
  -address bazzite-test.example:2222 \
  -output-dir ./bazzite-test
```

For Tailcat, add `-tailcat-address ROUTE`; keep `-enrollment-address` set to
the enrollment port and `-address` set to the logical SSH host and port. The
resulting `client-key` authenticates the transport. The bundle also contains
`endpoint.json` with the endpoint ID and public key fingerprints. Enrollment
does not grant an operator role or authorize an operation; operators and
approvers still need the keys and policy assignments listed in the endpoint
policy. The agent can list and revoke enrolled transport keys:

```sh
./shellless-agent-linux-amd64 -state state.db -list-enrolled-clients
./shellless-agent-linux-amd64 -state state.db \
  -revoke-client-fingerprint 'SHA256:CLIENT_FINGERPRINT'
```

Revocation applies to keys enrolled in the state database. If the agent also
uses a static `-client-key` file, remove that key from the file and restart the
agent. Host and receipt key rotation remain manual.

## Prepare an offline approval

The operator and approver use distinct Ed25519 keys and a trusted copy of the
endpoint's policy. The policy lists operations, exact argument vectors, eligible
operator and approver IDs, and the quorum for each operation. A policy-defined
command also names its absolute executable, read-only runtime profile, timeout,
output limit, and optional read-only paths. These settings are included in the
policy digest. A policy exception lists alternate `argument_overrides`, sets
`approval_override: true`, and requires a quorum of at least two. The operator
can select one with `propose -arguments-json '["arg", "value"]'`; inspection
shows that the proposal uses the override. Artifact signing keys should be
provisioned separately from SSH transport keys.

```sh
./shellless-linux-amd64 propose -policy policy.json -policy-authority-key policy-authority.pub \
  -key operator-key \
  -operator alice uptime > proposal.json
./shellless-linux-amd64 inspect -policy policy.json -policy-authority-key policy-authority.pub proposal.json
./shellless-linux-amd64 approve -policy policy.json -policy-authority-key policy-authority.pub \
  -key approver-key \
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
  -policy policy.json -policy-authority-key policy-authority.pub -receipt-key receipt-key
./shellless-agent-linux-amd64 -state state.db -policy policy.json \
  -policy-authority-key policy-authority.pub \
  -receipt-key receipt-key -host-key host-key -client-key client-key.pub
./shellless-linux-amd64 submit -identity client-key -known-hosts known_hosts \
  -receipt-key receipt-key.pub proposal.json approval.json
```

The client verifies the signed receipt, its output hashes, and the signed audit
link before printing the response as JSON. Repeating the same submission while
its proposal and policy are still valid returns the stored receipt and link.
To retrieve a receipt after the proposal expires, use the original proposal
and its operator signing key. The key must still be enrolled in the current
endpoint policy. The lookup verifies a fresh proof of possession and cannot
reserve or execute an operation.

```sh
./shellless-linux-amd64 receipt -identity client-key -known-hosts known_hosts \
  -receipt-key receipt-key.pub -key operator-key proposal.json
```

See the [audit guide](docs/auditing.md) to retain signed checkpoints outside
the endpoint and verify exported receipt chains. A result's link can be saved
as a checkpoint with `shellless audit-checkpoint`; the agent exports its ledger
with `shellless-agent -state state.db -export-audit audit-bundle.json`.

For a monitor session, lookup returns the signed receipt and audit link without
replaying terminal output.
If the agent reserved the request and stopped before recording its outcome,
the same request cannot run again. Keep the current database with the enrolled
agent. Restoring stale state can discard replay and policy history.

The built-in `uptime` operation has an empty argument list and returns the
kernel's uptime and idle-time values in seconds. A policy-defined command runs
under the `readonly-command` profile: no shell, network, writeable host paths,
capabilities, or subprocess creation. Bubblewrap and the syscall filter must
be available. The Bazzite update diagnostic still needs to be selected and
validated on the target workstation. The [smoke check](scripts/check-diagnostic)
exercises approval, rejection, and restart recovery using built Linux executables.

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

## Connect through embedded Tailcat

The agent can embed Tailcat and expose its SSH listener through a Tailcat
address. Start it with `-transport tailcat`; `-listen` supplies the TCP port
used inside the tunnel. The agent prints the generated Tailcat address once to
standard output. Deliver it to the client over a private channel. The address
is a routing capability and does not replace SSH host-key verification.

```sh
./shellless-agent-linux-amd64 -transport tailcat -listen 127.0.0.1:2222 \
  -host-key host-key -client-key client-key.pub
```

On the client, pass the Tailcat address with `-tailcat-address`. Keep
`-address` set to the logical SSH host and port used by `known_hosts`.

```sh
./shellless-linux-amd64 -identity client-key -known-hosts known_hosts \
  -address 127.0.0.1:2222 -tailcat-address TAILCAT_ADDRESS
```

Direct TCP remains the default. The Tailcat library is pinned in `go.mod` and
is included in the release notice archive.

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
