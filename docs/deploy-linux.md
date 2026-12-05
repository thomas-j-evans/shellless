# Linux deployment

Use the artifact for your CPU architecture. The initial service baseline
is Ubuntu 24.04 with systemd and procfs. The uptime diagnostic runs without
host application libraries. The optional monitor profile also requires
Bubblewrap, read-only-capable htop, and support for the namespace and
seccomp controls described in the [README](../README.md).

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
Install the endpoint policy, SSH host private key, receipt private key, and
authorized client public key as `policy.json`, `host-key`, `receipt-key`, and
`client-key.pub`. Set ownership to `root:shellless` and mode to `0640`.
Distribute the corresponding host and receipt public keys to operators over
an authenticated channel. Keep operator approval-signing keys off the agent.

Create `/var/lib/shellless` with ownership `shellless:shellless` and mode
`0700`. Initialize the database once as the service account:

```sh
sudo -u shellless /usr/local/libexec/shellless-agent -init-state \
  -state /var/lib/shellless/state.db -policy /etc/shellless/policy.json \
  -receipt-key /etc/shellless/receipt-key
```

Install [the service unit](../deploy/linux/shellless-agent.service) as
`/etc/systemd/system/shellless-agent.service`. Its default listener is
loopback. For direct access set `SHELLLESS_LISTEN` to a private interface
address and port in the root-owned `/etc/shellless/agent.env`. For an external
connector leave the listener on loopback. Set `SHELLLESS_MONITOR=true` only
after validating local confinement on the actual target.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now shellless-agent.service
sudo systemctl status shellless-agent.service
```

Verify enrollment by completing one approved uptime request and checking
its receipt from the operator CLI.

On a disposable native Linux host, the release validation workflow runs
`scripts/check-systemd-linux` against the verified artifacts. It installs
the service unit with temporary paths and an isolated account, checks that
the agent runs unprivileged, restarts it, and verifies policy revocation.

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
