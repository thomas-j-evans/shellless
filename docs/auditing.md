# Receipt audit and checkpoints

Each newly finalized result is stored with a signed audit link. The link binds
the unchanged v1 receipt digest to an endpoint, a sequence number, and the
previous signed link digest. Receipt, link, replay result, and ledger row are
committed in one SQLite transaction. New clients use the `*-v2` SSH
subsystems for submission, receipt lookup, and monitor sessions; the v1
subsystems retain their previous message shape for older clients.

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
links. Previously retained v1 receipts remain readable from request replay
state, but are not retroactively inserted into the signed chain. Receipt key
rotation also starts a new trust relationship and requires a separately
recorded migration/checkpoint procedure before it is supported.
