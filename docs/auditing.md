# Receipt audit and checkpoints

Each newly finalized result is stored with a signed audit link. The link binds
the current receipt digest to an endpoint, a sequence number, and the previous
signed link digest. Receipt, link, replay result, and ledger row are committed
in one SQLite transaction. Current clients use the `*-v2` SSH subsystems for
submission, receipt lookup, and monitor sessions. The `v1` and `v2` labels are
pre-v1 implementation versions, not a promise to retain either shape; client,
agent, and receipt changes may be coordinated before the first stable product
release. Preserve or deliberately migrate persisted replay and audit state
when formats change.

## Retain a checkpoint independently

The updated client prints an `AuditedResponse` containing the receipt and its
signed link. After verifying a result, copy a checkpoint to storage outside
the endpoint and keep it with the endpoint ID and trusted receipt public key:

```sh
shellless audit-checkpoint -receipt-key receipt-key.pub result.json \
  > audit-checkpoint.json
```

The checkpoint is the signed audit link from that result. Save it to an
independently controlled system, so deleting or replacing the endpoint's local
ledger cannot replace the auditor's expected sequence and chain head.
Checkpoint regularly. A checkpoint cannot reveal receipts omitted after the
most recent independently retained checkpoint.

## Export and verify

The endpoint can export its signed ledger without starting the listener. The
destination must be new; it is created with mode `0600`:

```sh
shellless-agent -state /var/lib/shellless/state.db \
  -export-audit ./audit-bundle.json
```

Transfer the bundle and the independently retained checkpoint to the auditor.
Verify the signatures and chain against the trusted receipt public key:

```sh
shellless audit-verify -receipt-key receipt-key.pub \
  -checkpoint audit-checkpoint.json audit-bundle.json
```

Without `-checkpoint`, the verifier requires the full exported chain to start
at sequence 1. With a checkpoint, it accepts either a suffix beginning at the
next sequence or a full export containing the exact checkpoint, and verifies
all following links. It rejects changed signatures, changed receipt bindings,
gaps, wrong endpoint identities, and exports that do not reach the retained
checkpoint.

The chain begins with the first result finalized by a version carrying audit
links. The current implementation can still return earlier receipts from
request replay state, but does not retroactively insert them into the signed
chain. That pre-v1 behavior may change with a deliberate state or receipt
migration.

For a receipt-key rotation, retain each old public key and record the first
audit sequence signed by each replacement key through an authenticated
channel. Give the verifier the original key and every transition:

```sh
shellless audit-verify -receipt-key receipt-key-initial.pub \
  -receipt-key-from 125=receipt-key-rotated.pub \
  -checkpoint audit-checkpoint.json audit-bundle.json
```

Each `-receipt-key-from` value is `FIRST_SEQUENCE=PUBLIC_KEY_FILE`; the flag
can be repeated for later rotations. The verifier checks receipts and links
with the key assigned to their sequence, while preserving one hash chain
across key changes. The transition sequence and public key are trust inputs:
obtain and retain them independently, not from the audit bundle being checked.
An incorrect or missing transition fails signature verification. Key rotation
does not reset the sequence or chain. Keep a checkpoint across the rotation
and retain all old public keys needed to verify older records.
