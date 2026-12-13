# Linux deployment

Use the artifact for your CPU architecture. The initial service baseline
is Ubuntu 24.04 with systemd and procfs. The uptime diagnostic runs without
host application libraries. Policy-defined read-only commands and the optional
monitor profile require Bubblewrap and support for the namespace and seccomp
controls described in the [README](../README.md). The monitor also requires
read-only-capable htop.

On a host enforcing Ubuntu's AppArmor user namespace restrictions, verify
that the installed Bubblewrap executable has the required namespace
permissions under the service account. The monitor smoke check exercises
this before the profile is enabled. [Ubuntu 24.04 release notes](https://documentation.ubuntu.com/release-notes/24.04/#unprivileged-user-namespace-restrictions)

## Install and enroll

Verify the download with a trusted copy of the verifier and the independently
obtained release public key. Run the agent under a dedicated unprivileged
account. Place the verified agent at `/usr/local/libexec/shellless-agent`
with ownership `root:root` and mode `0755`. Create the system user and group
`shellless` with no login shell.

Create `/etc/shellless` with ownership `root:shellless` and mode `0750`.
Generate the agent's SSH host and receipt keys on the endpoint:

```sh
sudo /usr/local/libexec/shellless-agent -init-keys /etc/shellless/identity
sudo chown -R root:shellless /etc/shellless/identity
sudo chmod 0750 /etc/shellless/identity
sudo chmod 0640 /etc/shellless/identity/host-key /etc/shellless/identity/receipt-key
sudo install -o root -g shellless -m 0640 /etc/shellless/identity/host-key /etc/shellless/host-key
sudo install -o root -g shellless -m 0640 /etc/shellless/identity/receipt-key /etc/shellless/receipt-key
```

Sign the policy with the offline authority key before copying it to the agent:

```sh
shellless policy-sign -policy policy-source.json -key policy-authority \
  > policy.json
```

Install the signed endpoint policy as `policy.json`, the policy authority's
public key as `policy-authority.pub`, and the agent's `host-key` and
`receipt-key`. The policy-signing private key stays offline. Set ownership to
`root:shellless` and private key modes to `0640`. Keep operator
approval-signing keys off the agent. The static `client-key.pub` file is
optional when enrollment state is present; the standard one-time enrollment
flow below does not need a pre-created client key file. Distribute the host,
receipt, and policy authority public keys to operators over an authenticated
channel.

Create `/var/lib/shellless` with ownership `shellless:shellless` and mode
`0700`. Initialize the database once as the service account:

```sh
sudo -u shellless /usr/local/libexec/shellless-agent -init-state \
  -state /var/lib/shellless/state.db -policy /etc/shellless/policy.json \
  -policy-authority-key /etc/shellless/policy-authority.pub \
  -receipt-key /etc/shellless/receipt-key
```

Install [the service unit](../deploy/linux/shellless-agent.service) as
`/etc/systemd/system/shellless-agent.service`. Its default listener is
loopback. For direct access set `SHELLLESS_LISTEN` to a private interface
address and port in the root-owned `/etc/shellless/agent.env`. For an external
connector leave the listener on loopback. Set `SHELLLESS_MONITOR=true` only
after validating local confinement on the actual target.

Before first start, set `SHELLLESS_ENROLLMENT=true` in the root-owned
`/etc/shellless/agent.env` to create a one-time invitation. For Tailcat, also
set `SHELLLESS_TRANSPORT=tailcat` and keep the SSH and enrollment listener ports
distinct. The unit defaults enrollment to disabled.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now shellless-agent.service
sudo systemctl status shellless-agent.service
```

The endpoint ID defaults to the policy target. The unit writes the invitation to
`/var/lib/shellless/enrollment-info` with mode `0600`; in Tailcat mode the route
is in the separate `/var/lib/shellless/tailcat-address` file. Deliver these
values using a separate authenticated channel. The invitation expires after
ten minutes and is removed after pairing or expiry. Restart the service to
create another invitation. The state database atomically consumes an
invitation and records the client's SSH public key. Transport enrollment does
not add operator or approver policy authority. After pairing, set
`SHELLLESS_ENROLLMENT=false` and restart the service to close the enrollment
listener. The enrolled client key remains authorized from the state database;
the service can run without `/etc/shellless/client-key.pub`. Then verify the
transport with the enrolled identity bundle. A policy-approved uptime request
also requires the operator and approver signing keys assigned by the endpoint
policy.

If pairing commits on the endpoint but the client does not save its identity,
list enrolled client fingerprints, revoke the orphaned key, and restart the
service to issue a fresh invitation:

```sh
sudo /usr/local/libexec/shellless-agent -state /var/lib/shellless/state.db \
  -list-enrolled-clients
sudo /usr/local/libexec/shellless-agent -state /var/lib/shellless/state.db \
  -revoke-client-fingerprint 'SHA256:CLIENT_FINGERPRINT'
sudo systemctl restart shellless-agent.service
```

For direct TCP, configure `SHELLLESS_ENROLLMENT_LISTEN` on a private interface
that the client can reach. For Tailcat, the unit exposes both the SSH listener
port and enrollment port through the same Tailcat address; configure distinct
ports using `SHELLLESS_LISTEN` and `SHELLLESS_ENROLLMENT_LISTEN`.

On a disposable native Linux host, the release validation workflow runs
`scripts/check-systemd-linux` against the verified artifacts. It installs
and enables the service unit with temporary paths and an isolated account,
checks that the agent runs unprivileged, confirms replay state survives restart
and atomic binary replacement, verifies policy revocation, then disables and
removes the service and checks that the listener and temporary state are gone.
This does not reboot the host; reboot persistence remains a target-system check.

## Update and revoke

Verify new binaries before installation. Stage the replacement in the same
directory as the installed binary, with root ownership and mode `0755`,
then rename it over the existing file and restart the service. Retain the
current enrolled state and configuration. Check an approved diagnostic and
review `journalctl -u shellless-agent.service` after restart.

For a policy change or key revocation, increment the policy epoch, update
the expiry, replace the policy atomically, and restart the service. An
agent startup rejects an older epoch or a different policy at its current
epoch. Restart terminates connections using the old policy. Clients must
re-propose with the new policy digest. SSH key revocation also requires
replacing the authorized client key and restarting.

To rotate the policy authority, stop the service, prepare a new authority key
offline, increment the policy epoch, and re-sign the policy with the new key.
Replace `policy-authority.pub` and `policy.json`, distribute the new public key
and signed policy to operator clients over an authenticated channel, then
restart the service. The agent stores the authority fingerprint with its
policy binding and rejects an authority change at the same epoch. A mismatched
key and policy fail closed. Keep the replay database and receipt identity
intact.

Host or receipt key rotation is a separate manual trust update. Preserve the
state database. For a host-key change, generate the replacement key on the
agent, then distribute its public key to each client through an authenticated
channel. Before restarting the agent, add a second `known_hosts` line for the
same logical `-address` used by Shellless, retaining the old line during the
change. The verifier accepts either explicitly trusted key for that address;
unknown keys still fail. Restart with the replacement private key and verify
the connection. After every client has moved successfully, remove the old
line and securely retire the old private key. Keep the old key available during
the rollout for rollback; never accept a key learned only from the network.

For receipt-key rotation, record the first audit sequence signed by the new
key and distribute that sequence and public key to auditors over an
authenticated channel. `audit-verify` accepts repeatable
`-receipt-key-from FIRST_SEQUENCE=PUBLIC_KEY_FILE` options so the chain remains
verifiable across rotations. Retain every old public key and independent
checkpoint needed for historical verification. Rotation does not reset the
sequence or authorize a new trust key by itself.

## Recover state

Stop the service before backing up the SQLite state directory. Keep the
database and any journal files together and protect them as you protect
the endpoint identity. Reuse the latest intact database. If you lose
current state or cannot establish its freshness, re-enroll with a new
endpoint ID and fresh host and receipt keys. Retire the old endpoint in
client trust configuration before enabling the replacement. Starting the
old endpoint identity with a stale or empty database can permit replay.

A request can remain reserved without a receipt if execution was interrupted.
Treat its outcome as indeterminate. The agent will refuse to execute that
same request again. Check the endpoint before issuing a separately approved
replacement.
