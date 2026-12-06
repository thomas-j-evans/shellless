# Interactive Shellless connection to Bazzite

This guide starts Shellless and Tailcat in foreground terminals for a temporary
connection test. It does not configure systemd or install a package. It assumes
the Bazzite workstation is x86_64, the Shellless agent executable is available
there, and this Codespace has `/tmp/shellless` and `/tmp/tailcat`.

The first connection only probes SSH authentication. The current agent can
serve that probe without endpoint policy files, but it will not run a diagnostic
until policy and receipt keys are provisioned.

## 1. Install Tailcat on Bazzite

These commands install the official static Linux amd64 binary under your home
directory, without layering an RPM into Bazzite. They assume `uname -m` reports
`x86_64`. The archive checksum is published on the
[Tailcat v0.8.0 release page](https://github.com/tailscale/tailcat/releases/tag/v0.8.0).

```sh
uname -m
curl -fL \
  https://github.com/tailscale/tailcat/releases/download/v0.8.0/tailcat_0.8.0_linux_amd64.tar.gz \
  -o /tmp/tailcat_0.8.0_linux_amd64.tar.gz
printf '%s  %s\n' \
  '46a243659c28249f42702ecad4af136a388d5c8f7a77a7eaaa77f98495d5ba61' \
  '/tmp/tailcat_0.8.0_linux_amd64.tar.gz' | sha256sum -c -
mkdir -p ~/.local/bin
tar -xzf /tmp/tailcat_0.8.0_linux_amd64.tar.gz -C ~/.local/bin tailcat
chmod 0755 ~/.local/bin/tailcat
~/.local/bin/tailcat --version
```

The last command should print `v0.8.0`. If the machine reports `aarch64`, use
the `linux_arm64` archive and its checksum from the release page instead.

## 2. Generate the client key in the Codespace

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

## 3. Generate the agent host key on Bazzite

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

## 4. Trust the agent host key in the Codespace

Save the Bazzite public key as `/tmp/shellless-keys/host-key.pub`, then build a
`known_hosts` entry for the logical SSH address used by Shellless:

```sh
{ printf '[127.0.0.1]:2222 '; cat /tmp/shellless-keys/host-key.pub; } \
  > /tmp/shellless-keys/known_hosts
chmod 600 /tmp/shellless-keys/known_hosts
```

This file must contain the Bazzite agent's SSH host public key. Do not put the
Tailcat address in `known_hosts`; Shellless passes that address to Tailcat as a
stream argument instead.

## 5. Start the agent and Tailcat on Bazzite

In one Bazzite terminal, start the agent in the foreground. Adjust the binary
path if it is not in the current directory:

```sh
./shellless-agent-linux-amd64 \
  -listen 127.0.0.1:2222 \
  -host-key ~/.config/shellless/host-key \
  -client-key ~/.config/shellless/client-key.pub
```

In a second Bazzite terminal, expose the loopback port through Tailcat:

```sh
~/.local/bin/tailcat serve --key=new 2222
```

Keep both processes running. Tailcat prints an address; treat it as a secret
and share it only with the intended client.

## 6. Probe from the Codespace

Use the fresh Tailcat address printed in step 5. Keep it private. The address
that was previously pasted into this guide has been removed; restart Tailcat
with `--key=new` to issue a fresh, one-run address.

```sh
TAILCAT_ADDRESS='paste-the-fresh-tailcat-address-here'
/tmp/shellless \
  -identity /tmp/shellless-keys/client \
  -known-hosts /tmp/shellless-keys/known_hosts \
  -address 127.0.0.1:2222 \
  -stream /tmp/tailcat \
  -stream-arg "$TAILCAT_ADDRESS" \
  -stream-arg 2222
```

Success prints `Shellless agent authenticated`. This probe verifies the
transport and host key; it does not execute a remote command.
