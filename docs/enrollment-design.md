# Enrollment protocol design

This is the protocol decision for roadmap milestone 3. It is a design gate, not
an implementation claim. Enrollment changes SSH transport trust only; it does
not enroll an operator, approve a policy, or grant operation authority.

## Invitation and pairing

- The agent creates a uniformly random 32-byte invitation (256 bits of
  entropy) and gives it a ten-minute lifetime. Endpoint state stores only the
  SHA-256 identifier, endpoint ID, expiry, and consumed flag. While the
  enrollment listener is running, the agent keeps the secret in memory and
  writes a mode-0600 pairing file for the local operator; that file is removed
  after consumption or expiry.
- The invitation is conveyed to the client through a separate authenticated
  channel. The Tailcat address or other route may be sent alongside it, but is
  never an identity credential. A short human-readable code is out of scope;
  there is no password-authenticated key exchange in this protocol.
- Pairing uses a dedicated enrollment transport, separate from the SSH
  listener. The client supplies its SSH public key. The agent supplies its
  endpoint ID, SSH host public key, and receipt verification public key. The
  separate pairing file carries the invitation expiry. No private key crosses
  the wire.
- Pairing uses the Noise pattern
  `Noise_XXpsk3_25519_ChaChaPoly_SHA256`.
  The invitation is the one-time PSK. The protocol prologue binds the version,
  endpoint ID, and invitation ID. Enrollment identity records are sent only
  inside the encrypted Noise channel. The implementation rejects unexpected
  message order, oversize frames, unknown fields, and non-canonical or trailing
  JSON data.
- Pairing succeeds only after both sides complete the Noise handshake and
  verify the endpoint and invitation binding. This prevents an
  unauthenticated relay from substituting keys. An attacker who obtains the
  invitation can enroll first; its short lifetime and independent delivery
  are therefore security requirements.

## Consumption, persistence, and recovery

- The agent marks the invitation consumed and stores the new client key in
  one durable enrollment-store transaction. Authorization uses that store and
  becomes visible only after commit. A consumed invitation cannot be retried,
  even if the response is lost. The client must request a new invitation
  after an interrupted or ambiguous pairing.
- The invitation-use record and new client public key are persisted in one
  SQLite transaction. Host and receipt keypairs remain in their local
  mode-restricted identity directory. Existing enrolled keys are not
  overwritten by re-enrollment. Rotation is an explicit administrative
  action with old-key revocation and audit evidence.
- The client writes the host public key to a `known_hosts` file using the
  logical SSH address and stores the receipt public key separately. The bundle
  includes the endpoint ID and both public identities. It refuses to replace
  an existing output directory. The bundle is assembled in a temporary
  directory with restrictive permissions, fsync, and atomic rename.
- If the endpoint commits but the client does not receive the response, the
  invitation remains consumed. Recovery requires an administrator to inspect
  the endpoint's enrolled key fingerprint with `-list-enrolled-clients`,
  revoke the orphaned key with `-revoke-client-fingerprint`, and issue a fresh
  invitation; it must not roll back invitation-use state.

Agent host and receipt keypairs are generated locally with
`shellless-agent -init-keys DIR`; the client SSH key is generated locally by
`shellless enroll`.
The client command writes its private key, SSH `known_hosts` entry, and receipt
public key to a new directory and refuses to replace an existing directory.
The endpoint ID for enrollment must match the policy target. The pairing
exchange does not enroll operator/approver keys or authorize a policy
operation. Client transport key revocation is available by fingerprint in the
agent CLI. Static client keys still require removal from their file and an
agent restart. Host and receipt key rotation requires stopping the agent,
creating replacement keys, updating the root-owned configuration, and
distributing the new public identities to every client over an authenticated
channel. Keep the endpoint state database and replay reservations intact.

For host-key rotation, stage the replacement public key as an additional
`known_hosts` entry for the same logical Shellless address on every client
before restarting the agent. The SSH verifier accepts either key during this
overlap, while unknown keys remain rejected. After clients confirm the new
identity, remove the old entry and retire its private key. Keep a protected
copy of the old private key until the rollout is confirmed so an interrupted
change can be rolled back without weakening host verification. This staged
procedure is documented; it still needs an end-to-end workstation rehearsal.

## Policy and freshness boundary

The pairing flow does not distribute policy. An offline Ed25519 authority
signs policy documents; the endpoint and operator tools verify them against a
separately provisioned authority public key. Policy expiry and the persisted
epoch provide local freshness and rollback checks. Endpoint state also binds the
policy-authority fingerprint; replacing that key requires increasing the
policy epoch. Policy changes and authority rotation remain administrative file
updates; remote policy updates are not part of enrollment. Transport
enrollment alone does not authorize an operation.

The implementation currently pins
[`github.com/flynn/noise` v1.1.0](https://pkg.go.dev/github.com/flynn/noise)
as a prototype dependency.

### Existing third-party review evidence

The [Cure53 2021 dnstt/TurboTunnel review](https://cure53.de/pentest-report_turbotunnel.pdf)
examined dnstt's use of `flynn/noise` and reported nonce overflow and
unconditional nonce increment on authentication failure, plus use of a
deprecated Curve25519 API. The [GitHub advisory](https://github.com/flynn/noise/security/advisories/GHSA-g9mp-8g3h-3c5c)
states the nonce issues were fixed in v1.0.0. The pinned v1.1.0 source checks
nonce bounds before encryption/decryption, increments the receive nonce only
after successful decryption, and uses `X25519` for Curve25519 operations
([state.go](https://github.com/flynn/noise/blob/v1.1.0/state.go),
[cipher_suite.go](https://github.com/flynn/noise/blob/v1.1.0/cipher_suite.go)).

This evidence concerns the library and an older dnstt integration; it is not a
review of Shellless's `Noise_XXpsk3_25519_ChaChaPoly_SHA256` configuration,
invitation lifecycle, prologue binding, framing, or recovery behavior. An
independent review of the current Shellless handshake and its use of the pinned
library remains a release gate. Maintenance and supply-chain review also
remain open. This document describes the current enrollment flow, not a
compatibility promise to retain an older SSH enrollment path. Shellless is
pre-v1 and enrollment, wire, and storage formats may change before the first
stable v1 release. Coordinate client and agent changes; migrate or deliberately
retire existing request, policy, enrollment, and audit state without silently
weakening replay protection or trust bindings. The current enrollment and
audit tables were added through state migrations, but future pre-v1 changes
may replace those formats.

The [independent review brief](enrollment-security-review.md) identifies the
integration scope, current test coverage, and questions for the reviewer. It is
preparation only; no independent review has been completed.
