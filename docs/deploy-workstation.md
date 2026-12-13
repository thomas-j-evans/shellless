# Workstation installation with a systemd user service

This path is for Bazzite and other Linux workstations where the agent should
run as the logged-in desktop user. It installs the verified standalone agent
without layering an RPM or running it in a container. The service starts with
the user's systemd session. To keep it running after logout and start it at
boot, enable systemd lingering as described below.

The agent runs with the permissions of the account that installs it. Use a
dedicated account and the [server deployment guide](deploy-linux.md) for a
headless or shared host.

## Prepare the signed policy

Create and sign the endpoint policy using the separately provisioned policy
authority, as described in [policy operations](policy-operations.md). Keep the
policy signing private key offline. Copy the signed policy and the authority's
public key to the workstation through a trusted channel. The policy target is
used as the endpoint ID.

## Verify and install

Obtain the release allowed-signers file independently and use a trusted copy of
`verify-linux` to verify the complete signed release bundle. Then run the agent
binary's built-in `install` command. It copies its running executable
byte-for-byte and creates the systemd user service itself; it needs no
installer script or service template. It also verifies the policy while
initializing the state database; setup stops if the policy signature, authority
key, or policy validity checks fail.

The installed executable has the same bytes as the verified release binary,
and the command prints its SHA-256 digest. A detached release signature still
verifies those bytes if the signature metadata is retained; the signature file
is not needed at runtime. The signed endpoint policy and authority public key
are copied unchanged. Host-level execution controls may also require an
administrator to approve the install location or its file-integrity metadata;
the installer does not change or bypass those controls.

### Prepare one bootstrap bundle

Use the trusted `shellless` client and the independently obtained release
allowed-signers file to prepare a self-contained bundle. The command verifies
the release signatures and signed endpoint policy before writing the bundle.
The bundle contains the same signed release files and policy for media transfer
or SSH delivery.

```sh
./shellless-linux-amd64 bootstrap prepare \
  -release production/shellless-linux-amd64 \
  -release-signers /trusted/path/release-allowed-signers \
  -version v0.1.0 -arch amd64 \
  -policy policy.signed.json \
  -policy-authority-key policy-authority.pub \
  -output shellless-workstation-amd64.tar.gz
```

The bundle does not contain agent private keys. The endpoint generates its host
and receipt keys when installed. Keep the release allowed-signers file
independently trusted; the copy inside the bundle is checked against it.

For a host whose SSH key is already trusted in `~/.ssh/known_hosts`, stream the
bundle over SSH and install it under the target user's account:

```sh
./shellless-linux-amd64 bootstrap ssh \
  -bundle shellless-workstation-amd64.tar.gz \
  -release-signers /trusted/path/release-allowed-signers \
  -version v0.1.0 \
  -target workstation-user@workstation \
  -transport tailcat
```

SSH host-key checking is strict. The target must be Linux on the architecture
in the bundle, and its user systemd manager must be available. The command
prints the one-time enrollment invitation and, for Tailcat, its route after
installation. Treat those values as secrets and deliver them to the client
over a separate authenticated channel. If SSH is unavailable, carry the same
bundle on removable media. On the target, extract it, verify the included
release with a trusted copy of `verify-linux`, then use the included client to
verify the bundle again and install it as the account that will own the service:

```sh
mkdir -m 700 shellless-bootstrap
tar -xzf shellless-workstation-amd64.tar.gz -C shellless-bootstrap
scripts/verify-linux amd64 v0.1.0 /trusted/path/release-allowed-signers \
  shellless-bootstrap/release
shellless-bootstrap/release/shellless-linux-amd64 bootstrap install \
  -bundle shellless-workstation-amd64.tar.gz \
  -release-signers /trusted/path/release-allowed-signers \
  -version v0.1.0 \
  -transport tailcat
```

Run as the regular account that should own and run the endpoint service:

```sh
scripts/verify-linux amd64 v0.1.0 allowed_signers dist-amd64
./dist-amd64/shellless-agent-linux-amd64 install \
  -policy /path/to/policy.json \
  -policy-authority-key /path/to/policy-authority.pub \
  -transport tailcat
```

Running the downloaded executable with no arguments detects that it is outside
the install location and starts the guided setup. The explicit `install`
subcommand supports scripted or non-interactive use. The command creates the
agent host and receipt keys locally, initializes replay
and enrollment state, imports the signed policy, and enables
`shellless-agent.service` in the user's systemd manager. It refuses to
overwrite an existing Shellless installation. The SSH client identity is
generated on the client during pairing; its private key is not copied to the
workstation. Running `shellless-agent install` without options prompts for
missing policy files and transport settings. It defaults to Tailcat and
loopback listener addresses. Pass the flags shown above for a non-interactive
setup. Running the installed executable without arguments does not reinstall
it; manage it through `systemctl --user`.

Tailcat is the default transport and does not require a separate executable.
The service writes the one-time invitation to
`~/.local/share/shellless/enrollment-info` and its routing address to
`~/.local/share/shellless/tailcat-address`. These files are private to the
installing user. Read them locally and deliver the invitation and route to the
client over a separate authenticated channel. The route is a capability, not a
replacement for SSH host-key verification.

For direct TCP, select `tcp` and pass SSH and enrollment listener addresses on
the private network. Both ports must be reachable by the client, and the
addresses must be distinct:

```sh
./dist-amd64/shellless-agent-linux-amd64 install \
  -policy /path/to/policy.json \
  -policy-authority-key /path/to/policy-authority.pub \
  -transport tcp \
  -listen 192.168.1.20:2222 \
  -enrollment-listen 192.168.1.20:2223
```

Do not bind these listeners to an untrusted public interface. Configure the
host firewall and network so only intended clients can reach the enrollment
port.

Check the service and its logs with:

```sh
systemctl --user status shellless-agent.service
journalctl --user -u shellless-agent.service
```

To start the service at boot when the user is not logged in, enable lingering
for this account:

```sh
sudo loginctl enable-linger "$USER"
```

Systemd user services start automatically with a user session; lingering keeps
the user manager alive without one. See the [systemd `loginctl` documentation](https://www.freedesktop.org/software/systemd/man/255/loginctl.html).

## Pair a client

On the client, use the invitation token from `enrollment-info` and the route
from `tailcat-address` (omit `-tailcat-address` for direct TCP). Keep the
logical SSH address and enrollment address on their respective ports:

```sh
./shellless-linux-amd64 enroll \
  -invitation TOKEN \
  -enrollment-address ENDPOINT:2223 \
  -tailcat-address TAILCAT_ROUTE \
  -address ENDPOINT:2222 \
  -output-dir ./workstation-client
```

For direct TCP, set `-enrollment-address` to the reachable enrollment listener,
set `-address` to the reachable SSH listener, and remove `-tailcat-address`.
The output directory contains the client's private transport key, a
`known_hosts` entry for the agent's trusted host key, the receipt public key,
and endpoint identity metadata. Protect the directory and do not send the
private key back to the endpoint.

After pairing, close the enrollment listener by setting
`SHELLLESS_ENROLLMENT=false` in `~/.config/shellless/agent.env` and restarting
the service:

```sh
systemctl --user restart shellless-agent.service
```

The enrolled client key remains authorized in the state database. Enrollment
does not grant an operator role or authorize an operation. The operator and
approver keys must still be listed in the signed endpoint policy. Use the
[README approval workflow](../README.md#prepare-an-offline-approval) to propose
and approve an operation.

To stop and disable the service:

```sh
systemctl --user disable --now shellless-agent.service
```

## Update the agent

Use a trusted copy of `verify-linux` and verify the new release before replacing
the installed binary. Stop the service, stage the new executable beside the
current one, atomically replace it, then start the service again:

```sh
scripts/verify-linux amd64 v0.1.1 allowed_signers dist-amd64
systemctl --user stop shellless-agent.service
install -m 0755 dist-amd64/shellless-agent-linux-amd64 \
  "$HOME/.local/lib/shellless/shellless-agent.new"
mv "$HOME/.local/lib/shellless/shellless-agent.new" \
  "$HOME/.local/lib/shellless/shellless-agent"
systemctl --user start shellless-agent.service
```

Keep `~/.local/share/shellless/state.db` and the identity keys. Policy changes
must follow the policy epoch and authority-key rules in the [server deployment
guide](deploy-linux.md#update-and-revoke). For recovery, use its
[state recovery guidance](deploy-linux.md#recover-state); the same replay-state
precautions apply to a user service.
