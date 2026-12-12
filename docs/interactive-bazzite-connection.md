# Temporary interactive Shellless connection to Bazzite

For an installed agent that runs as a systemd user service and uses the current
one-time enrollment flow, follow the [workstation installation guide](deploy-workstation.md).
This page documents a temporary foreground probe only.

This guide starts the Shellless agent with its embedded Tailcat transport in
the foreground for a temporary connection test. It does not configure systemd
or install a package. It assumes the Shellless agent executable is available
on Bazzite and this Codespace has the Shellless client at `/tmp/shellless`.

The first connection only probes SSH authentication. The current agent can
serve that probe without endpoint policy files, but it will not run a diagnostic
until policy and receipt keys are provisioned.

The static client-key exchange below is only for this temporary transport
probe; it does not exercise the current one-time enrollment flow. For a fresh
enrolled client identity, follow [Pair a client with a one-time invitation in
the README](../README.md#pair-a-client-with-a-one-time-invitation). Treat this
probe setup as disposable and remove its key files when finished.

## 1. Generate the client key in the Codespace

The client private key stays in the Codespace. Shellless currently cannot read
passphrase-protected SSH keys, so this temporary key has no passphrase; keep it
private and do not commit it.

```sh
mkdir -p /tmp/shellless-keys
chmod 700 /tmp/shellless-keys
ssh-keygen -q -t ed25519 -N '' -C shellless-client \
  -f /tmp/shellless-keys/client
chmod 600 /tmp/shellless-keys/client
```

Transfer `/tmp/shellless-keys/client.pub` to Bazzite through an existing
trusted channel. Only the `.pub` file goes to Bazzite.

## 2. Generate the agent host key on Bazzite

Run these commands as the ordinary user who will run the agent:

```sh
mkdir -p ~/.config/shellless
chmod 700 ~/.config/shellless
ssh-keygen -q -t ed25519 -N '' -C shellless-bazzite-host \
  -f ~/.config/shellless/host-key
chmod 600 ~/.config/shellless/host-key
```

Put the client public key from step 1 at
`~/.config/shellless/client-key.pub`, then restrict its permissions:

```sh
chmod 600 ~/.config/shellless/client-key.pub
```

Copy `~/.config/shellless/host-key.pub` back to the Codespace through the
trusted channel. Never transfer either private key.

## 3. Trust the agent host key in the Codespace

Save the Bazzite public key as `/tmp/shellless-keys/host-key.pub`, then build a
`known_hosts` entry for the logical SSH address used by Shellless:

```sh
{ printf '[127.0.0.1]:2222 '; cat /tmp/shellless-keys/host-key.pub; } \
  > /tmp/shellless-keys/known_hosts
chmod 600 /tmp/shellless-keys/known_hosts
```

This file must contain the Bazzite agent's SSH host public key. Do not put the
Tailcat address in `known_hosts`; the logical SSH address identifies the host
key, while `-tailcat-address` supplies only the route.

## 4. Start the agent with embedded Tailcat on Bazzite

Start the agent in the foreground. It will create a one-run Tailcat address
and write it to the private file below; no separate Tailcat installation or
process is needed:

```sh
./shellless-agent-linux-amd64 \
  -transport tailcat \
  -listen 127.0.0.1:2222 \
  -host-key ~/.config/shellless/host-key \
  -client-key ~/.config/shellless/client-key.pub \
  -tailcat-address-file ~/.config/shellless/tailcat-address
```

In a second Bazzite terminal, transfer the address through the existing trusted
channel. Treat it as a secret routing capability:

```sh
cat ~/.config/shellless/tailcat-address
```

Keep the agent process running.

## 5. Probe from the Codespace

Read the fresh Tailcat address from the Bazzite file created in step 4. Keep it
private. Restart the Shellless agent to issue a fresh, one-run address.

```sh
TAILCAT_ADDRESS='paste-the-fresh-tailcat-address-here'
/tmp/shellless \
  -identity /tmp/shellless-keys/client \
  -known-hosts /tmp/shellless-keys/known_hosts \
  -address 127.0.0.1:2222 \
  -tailcat-address "$TAILCAT_ADDRESS"
```

Success prints `Shellless agent authenticated`. This probe verifies the
transport and host key; it does not execute a remote command.
