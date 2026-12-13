# Independent enrollment security review brief

**Status:** Review brief prepared; no independent review has been commissioned
or completed. This brief is preparation for a reviewer, not evidence that the
implementation is secure or production-ready. Review the exact commit proposed
for release and record that commit in the final report.

## Scope

Review Shellless's one-time invitation exchange and its use of
`github.com/flynn/noise` as implemented in:

- `internal/enrollment/enrollment.go`: invitation encoding, `Noise_XXpsk3_25519_ChaChaPoly_SHA256`, prologue construction, handshake message ordering, encrypted identity exchange, framing, and strict JSON decoding.
- `cmd/shellless-agent/main.go`: invitation creation and expiry, enrollment listener concurrency, pairing-file permissions and removal, and invocation of the enrollment handler.
- `internal/agent/state.go`: invitation hashing, endpoint and expiry binding, atomic consumption, concurrent-use handling, and enrolled-key persistence.
- `cmd/shellless/enroll.go`: client key generation, pairing invocation, host/receipt identity handling, and atomic identity-bundle creation.
- `internal/enrollment/enrollment_test.go`, `internal/enrollment/integration_test.go`, and `internal/agent/state_test.go`: current protocol, integration, recovery, and persistence coverage.

The exchange bootstraps SSH transport identity only. It must not grant policy,
operator, approval, or execution authority. The independently reviewed object
is the Shellless integration and its operational assumptions, not just the
Noise library.

## Questions for the reviewer

1. Is the selected Noise pattern, PSK placement, cipher suite, and use of
   ephemeral/static keys correct for the intended mutual authentication and
   key-confirmation properties? Are there downgrade, reflection, replay, or
   cross-protocol risks?
2. Does prologue construction bind the protocol version, endpoint identity,
   and one-time invitation unambiguously? Are endpoint identifiers validated
   or encoded so distinct values cannot collide in the transcript?
3. Does the 256-bit invitation secret stay confidential and disappear from
   logs, files, errors, and process-visible state after use or expiry? Is the
   separately authenticated delivery channel an adequate trust assumption?
4. Can malformed, oversized, truncated, reordered, non-canonical, or
   unauthenticated frames cause unsafe state changes, excessive resource use,
   or a denial of service beyond the documented eight-connection limit and
   ten-second deadline?
5. Is invitation consumption atomic under concurrent attempts and failures?
   Does the lost-response path fail safely without enabling reuse or leaving
   an untracked client key that can be mistaken for a successful enrollment?
6. Are the host and receipt public identities returned to the client bound to
   the intended agent, and are they stored and presented without replacing
   conflicting existing trust?
7. Which negative tests, property tests, fuzz targets, or state-machine tests
   are missing to substantiate the implementation's claimed invariants?

Please report findings with severity, affected commit and code path, impact,
reproduction steps, and a concrete remediation. Include any assumptions that
could not be verified. Retest fixes against the same threat model and identify
remaining issues explicitly.

## Existing evidence and limits

The current tests cover successful pairing, wrong invitation rejection,
interrupted handshake without commit followed by retry, response loss after
commit followed by replay rejection, atomic invitation consumption, duplicate
and expired invitations, and pairing followed by SSH authentication. CI runs
these tests with the race detector on native Linux
AMD64 and ARM64. Fuzz targets cover invitation token canonicality, bounded
frame parsing, and canonical JSON payload decoding. The standard CI test run
executes their seed corpus, including the parser regression and lost-response
replay test, in [validation run 47610335016](https://github.com/thomas-j-evans/shellless/actions/runs/47610335016).
CI now fuzzes each target for one minute on native AMD64. [Validation run
47610803489](https://github.com/thomas-j-evans/shellless/actions/runs/47610803489)
completed all three campaigns: 289,818 invitation cases, 531,448 frame cases,
and 509,342 payload cases. On 2026-12-06, local AMD64 campaigns then ran each
target for five minutes with four workers using Go 1.27.4. They completed
507,699 invitation cases, 498,806 frame cases, and 527,135 payload cases,
with no crashes or failing inputs. This closes the planned longer-duration
fuzz run; it does not replace independent protocol review or establish that
the fuzz corpus covers all protocol invariants.

The Cure53 2021 review and the `flynn/noise` advisory document issues in older
library versions. The pinned v1.1.0 source contains fixes for those reported
nonce issues, but that evidence does not review Shellless's pattern setup,
prologue, framing, persistence, expiry, or recovery. It cannot substitute for
this independent integration review; see [the enrollment design](enrollment-design.md).

## Release gate

Do not mark the enrollment review complete until a qualified reviewer has
examined the exact release candidate, the report and fixes are recorded, and
remaining findings have explicit disposition. This review does not by itself
validate Bazzite deployment, Tailcat networking, execution confinement, policy
authorization, release signing, or the rest of the system.
