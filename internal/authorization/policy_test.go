package authorization

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/thomas-j-evans/shellless/internal/protocol"
)

func TestAuthorize(t *testing.T) {
	now := time.Unix(1000, 0)
	keyPair := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, key
	}
	operatorPub, operator := keyPair()
	approverPub, approver := keyPair()
	policy := Policy{
		Realm: "lab", Target: "one", Epoch: 1, ExpiresAt: 1200,
		Operators: map[string]ed25519.PublicKey{"operator": operatorPub},
		Approvers: map[string]ed25519.PublicKey{
			"approver": approverPub, "alias": approverPub, "operator-alias": operatorPub,
		},
		Operations: map[string]Operation{"uptime": {
			Operators: []string{"operator"}, Approvers: []string{"approver", "alias", "operator-alias"}, Quorum: 1,
		}},
	}
	policyDigest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	manifest := protocol.Proposal{
		Version: protocol.Version, ID: "0123456789abcdef0123456789abcdef", Realm: "lab",
		Target: "one", Operator: "operator", Policy: policyDigest, Operation: "uptime",
		IssuedAt: 990, ExpiresAt: 1010,
	}
	proposal, err := manifest.Sign(operator)
	if err != nil {
		t.Fatal(err)
	}
	proposalDigest, err := protocol.Digest(proposal)
	if err != nil {
		t.Fatal(err)
	}
	decide := func(signer, choice string, key ed25519.PrivateKey) protocol.Signed[protocol.Decision] {
		t.Helper()
		signed, err := (protocol.Decision{
			Version: protocol.Version, Proposal: proposalDigest, Approver: signer, Choice: choice,
		}).Sign(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	approval := decide("approver", protocol.Approve, approver)
	for _, tt := range []struct {
		name string
		edit func(*Policy, *protocol.Submission, *time.Time)
		want string
	}{
		{"valid", nil, ""},
		{"expired", func(_ *Policy, _ *protocol.Submission, at *time.Time) { *at = time.Unix(1010, 0) }, ""},
		{"expired policy", func(p *Policy, _ *protocol.Submission, _ *time.Time) { p.ExpiresAt = 1000 }, "invalid or expired"},
		{"policy change", func(p *Policy, _ *protocol.Submission, _ *time.Time) { p.Epoch++ }, ""},
		{"wrong endpoint", func(p *Policy, _ *protocol.Submission, _ *time.Time) { p.Target = "two" }, ""},
		{"missing approval", func(_ *Policy, s *protocol.Submission, _ *time.Time) { s.Decisions = nil }, ""},
		{"tampered proposal", func(_ *Policy, s *protocol.Submission, _ *time.Time) { s.Proposal.Body.ExpiresAt++ }, ""},
		{"re-signed proposal with old approval", func(_ *Policy, s *protocol.Submission, _ *time.Time) {
			body := s.Proposal.Body
			body.ExpiresAt++
			signed, err := body.Sign(operator)
			if err != nil {
				t.Fatal(err)
			}
			s.Proposal = signed
		}, ""},
		{"rejection", func(_ *Policy, s *protocol.Submission, _ *time.Time) {
			s.Decisions[0] = decide("approver", protocol.Reject, approver)
		}, ""},
		{"duplicate approver key", func(_ *Policy, s *protocol.Submission, _ *time.Time) {
			s.Decisions = append(s.Decisions, decide("alias", protocol.Approve, approver))
		}, ""},
		{"operator key under alias", func(_ *Policy, s *protocol.Submission, _ *time.Time) {
			s.Decisions[0] = decide("operator-alias", protocol.Approve, operator)
		}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			current := policy
			at := now
			request := protocol.Submission{Proposal: proposal, Decisions: []protocol.Signed[protocol.Decision]{approval}}
			if tt.edit != nil {
				tt.edit(&current, &request, &at)
			}
			accepted, err := current.Authorize(request, at)
			if tt.edit != nil {
				if err == nil {
					t.Fatal("invalid submission was authorized")
				}
				if tt.want != "" && !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("error = %q, want %q", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if accepted.Proposal != proposalDigest || len(accepted.Decisions) != 1 {
				t.Fatalf("unexpected authorization bindings: %+v", accepted)
			}
		})
	}
}

func TestPolicyCommandRuntimeAndExceptionQuorum(t *testing.T) {
	base := Operation{
		Operators: []string{"operator"}, Approvers: []string{"a", "b"}, Quorum: 2,
		Arguments: []string{"status"}, ArgumentOverrides: [][]string{{"refresh", "--force"}},
		ExecutableOverrides: []string{"/usr/bin/systemctl"},
		Executable:          "/usr/bin/rpm-ostree", RuntimeProfile: "readonly-command",
		TimeoutSeconds: 30, OutputLimitBytes: 8192, ReadOnlyPaths: []string{"/ostree/deploy"},
		ApprovalOverride: true,
	}
	if !validOperation(base) {
		t.Fatal("valid policy command rejected")
	}
	external := base
	external.Executable = "/opt/shellless/bin/diagnostic"
	if !validOperation(external) {
		t.Fatal("policy-defined executable outside /usr was rejected")
	}
	if !AllowsExecutable(base, base.Executable) || !AllowsExecutable(base, "/usr/bin/systemctl") ||
		AllowsExecutable(base, "/usr/bin/cat") {
		t.Fatal("listed executable alternatives were not enforced")
	}
	flexible := base
	flexible.ArgumentOverrides = nil
	flexible.ExecutableOverrides = nil
	if !validOperation(flexible) || !AllowsArguments(flexible, []string{"refresh", "--force", "--yes"}) {
		t.Fatal("unlisted bounded argv was rejected despite policy-enabled approval override")
	}
	if !AllowsExecutable(flexible, "/usr/bin/systemctl") || AllowsExecutable(flexible, "/tmp/unsafe") {
		t.Fatal("approval override did not allow only valid executable paths")
	}
	if AllowsArguments(flexible, []string{strings.Repeat("x", maxArgumentBytes+1)}) ||
		AllowsArguments(flexible, []string{"bad\x00arg"}) {
		t.Fatal("approval override bypassed the agent's argument bounds")
	}
	for _, mutate := range []struct {
		name string
		edit func(*Operation)
	}{
		{"relative executable", func(op *Operation) { op.Executable = "bin/diagnostic" }},
		{"unknown profile", func(op *Operation) { op.RuntimeProfile = "interactive" }},
		{"unbounded time", func(op *Operation) { op.TimeoutSeconds = 301 }},
		{"oversized output", func(op *Operation) { op.OutputLimitBytes = 17 << 10 }},
		{"state directory", func(op *Operation) { op.ReadOnlyPaths = []string{"/var/lib/shellless"} }},
		{"temporary directory", func(op *Operation) { op.ReadOnlyPaths = []string{"/tmp/diagnostic"} }},
		{"state ancestor", func(op *Operation) { op.ReadOnlyPaths = []string{"/etc"} }},
		{"filesystem root", func(op *Operation) { op.ReadOnlyPaths = []string{"/"} }},
		{"exception without quorum", func(op *Operation) { op.Quorum = 1 }},
		{"override without exception marker", func(op *Operation) { op.ApprovalOverride = false }},
		{"NUL in override argument", func(op *Operation) { op.ArgumentOverrides = [][]string{{"bad\x00arg"}} }},
		{"executable override without exception marker", func(op *Operation) {
			op.ApprovalOverride = false
			op.ExecutableOverrides = []string{"/usr/bin/systemctl"}
		}},
		{"executable override path in temp", func(op *Operation) { op.ExecutableOverrides = []string{"/tmp/tool"} }},
		{"overlong executable override", func(op *Operation) {
			op.ExecutableOverrides = []string{"/usr/bin/" + strings.Repeat("x", maxExecutablePathBytes)}
		}},
		{"too many executable overrides", func(op *Operation) { op.ExecutableOverrides = make([]string, maxExecutableOverrideSet+1) }},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			op := base
			op.ReadOnlyPaths = append([]string(nil), base.ReadOnlyPaths...)
			mutate.edit(&op)
			if validOperation(op) && !(op.ApprovalOverride && op.Quorum < 2) {
				t.Fatal("invalid policy command accepted")
			}
		})
	}
	if !AllowsArguments(base, []string{"status"}) || !AllowsArguments(base, []string{"refresh", "--force"}) {
		t.Fatal("policy default or explicitly declared override arguments rejected")
	}
	if AllowsArguments(base, []string{"refresh"}) || AllowsArguments(base, []string{"status", "--force"}) {
		t.Fatal("undeclared argument vector was allowed")
	}
}

func TestApprovalOverrideNeedsConfiguredQuorum(t *testing.T) {
	now := time.Unix(1000, 0)
	operatorPublic, operatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aPublic, aPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bPublic, bPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	operation := Operation{
		Operators: []string{"alice"}, Approvers: []string{"bob", "carol"}, Quorum: 2,
		Arguments:  []string{"status"},
		Executable: "/usr/bin/rpm-ostree", RuntimeProfile: "readonly-command",
		TimeoutSeconds: 30, OutputLimitBytes: 8192, ReadOnlyPaths: []string{"/ostree/deploy"},
		ApprovalOverride: true,
	}
	policy := Policy{
		Realm: "lab", Target: "host", Epoch: 1, ExpiresAt: 1200,
		Operators:  map[string]ed25519.PublicKey{"alice": operatorPublic},
		Approvers:  map[string]ed25519.PublicKey{"bob": aPublic, "carol": bPublic},
		Operations: map[string]Operation{"rpm-ostree": operation},
	}
	policyDigest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	proposalBody := protocol.Proposal{
		Version: protocol.Version, ID: "0123456789abcdef0123456789abcdef", Realm: "lab", Target: "host",
		Operator: "alice", Policy: policyDigest, Operation: "rpm-ostree", Executable: "/usr/bin/systemctl",
		Arguments: []string{"refresh", "--force"},
		IssuedAt:  990, ExpiresAt: 1010,
	}
	proposal, err := proposalBody.Sign(operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	proposalDigest, err := protocol.Digest(proposal)
	if err != nil {
		t.Fatal(err)
	}
	decision := func(digest [32]byte, name, choice string, key ed25519.PrivateKey) protocol.Signed[protocol.Decision] {
		t.Helper()
		signed, err := (protocol.Decision{
			Version: protocol.Version, Proposal: digest, Approver: name, Choice: choice,
		}).Sign(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	one := protocol.Submission{Proposal: proposal, Decisions: []protocol.Signed[protocol.Decision]{
		decision(proposalDigest, "bob", protocol.Approve, aPrivate),
	}}
	if _, err := policy.Authorize(one, now); err == nil || !strings.Contains(err.Error(), "insufficient") {
		t.Fatalf("one approval authorized an override: %v", err)
	}
	two := one
	two.Decisions = append(two.Decisions, decision(proposalDigest, "carol", protocol.Approve, bPrivate))
	if _, err := policy.Authorize(two, now); err != nil {
		t.Fatalf("unlisted argv with approval override quorum was denied: %v", err)
	}
	proposalBody.Arguments = []string{"refresh", "--force", "--unverified"}
	mutatedProposal, err := proposalBody.Sign(operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	tampered := two
	tampered.Proposal = mutatedProposal
	if _, err := policy.Authorize(tampered, now); err == nil {
		t.Fatal("approvals for one argv were reused for a different argv")
	}
	mutatedDigest, err := protocol.Digest(mutatedProposal)
	if err != nil {
		t.Fatal(err)
	}
	mutated := protocol.Submission{Proposal: mutatedProposal, Decisions: []protocol.Signed[protocol.Decision]{
		decision(mutatedDigest, "bob", protocol.Approve, aPrivate),
		decision(mutatedDigest, "carol", protocol.Approve, bPrivate),
	}}
	if _, err := policy.Authorize(mutated, now); err != nil {
		t.Fatalf("second exact proposal with approval quorum was denied: %v", err)
	}

	proposalBody.Arguments = []string{"status"}
	proposalBody.Executable = "/usr/bin/cat"
	changedExecutable, err := proposalBody.Sign(operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	changedExecutableDigest, err := protocol.Digest(changedExecutable)
	if err != nil {
		t.Fatal(err)
	}
	changedExecutableRequest := protocol.Submission{Proposal: changedExecutable, Decisions: []protocol.Signed[protocol.Decision]{
		decision(changedExecutableDigest, "bob", protocol.Approve, aPrivate),
	}}
	if _, err := policy.Authorize(changedExecutableRequest, now); err == nil {
		t.Fatal("one approval authorized an executable override")
	}
	changedExecutableRequest.Decisions = append(changedExecutableRequest.Decisions,
		decision(changedExecutableDigest, "carol", protocol.Approve, bPrivate))
	if _, err := policy.Authorize(changedExecutableRequest, now); err != nil {
		t.Fatalf("exact executable override with approval quorum was denied: %v", err)
	}

	proposalBody.Executable = "/tmp/unsafe"
	unsafeExecutable, err := proposalBody.Sign(operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	unsafeDigest, err := protocol.Digest(unsafeExecutable)
	if err != nil {
		t.Fatal(err)
	}
	unsafeRequest := protocol.Submission{Proposal: unsafeExecutable, Decisions: []protocol.Signed[protocol.Decision]{
		decision(unsafeDigest, "bob", protocol.Approve, aPrivate),
		decision(unsafeDigest, "carol", protocol.Approve, bPrivate),
	}}
	if _, err := policy.Authorize(unsafeRequest, now); err == nil {
		t.Fatal("approval override accepted an executable in a forbidden runtime path")
	}

	restricted := operation
	restricted.ApprovalOverride = false
	restrictedPolicy := policy
	restrictedPolicy.Operations = map[string]Operation{"rpm-ostree": restricted}
	if _, err := restrictedPolicy.Authorize(mutated, now); err == nil {
		t.Fatal("unlisted argv was accepted after policy disabled approval overrides")
	}
}
