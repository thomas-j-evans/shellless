package authorization

import (
	"crypto/ed25519"
	"crypto/rand"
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
	}{
		{"valid", nil},
		{"expired", func(_ *Policy, _ *protocol.Submission, at *time.Time) { *at = time.Unix(1010, 0) }},
		{"policy change", func(p *Policy, _ *protocol.Submission, _ *time.Time) { p.Epoch++ }},
		{"wrong endpoint", func(p *Policy, _ *protocol.Submission, _ *time.Time) { p.Target = "two" }},
		{"missing approval", func(_ *Policy, s *protocol.Submission, _ *time.Time) { s.Decisions = nil }},
		{"tampered proposal", func(_ *Policy, s *protocol.Submission, _ *time.Time) { s.Proposal.Body.ExpiresAt++ }},
		{"re-signed proposal with old approval", func(_ *Policy, s *protocol.Submission, _ *time.Time) {
			body := s.Proposal.Body
			body.ExpiresAt++
			signed, err := body.Sign(operator)
			if err != nil {
				t.Fatal(err)
			}
			s.Proposal = signed
		}},
		{"rejection", func(_ *Policy, s *protocol.Submission, _ *time.Time) {
			s.Decisions[0] = decide("approver", protocol.Reject, approver)
		}},
		{"duplicate approver key", func(_ *Policy, s *protocol.Submission, _ *time.Time) {
			s.Decisions = append(s.Decisions, decide("alias", protocol.Approve, approver))
		}},
		{"operator key under alias", func(_ *Policy, s *protocol.Submission, _ *time.Time) {
			s.Decisions[0] = decide("operator-alias", protocol.Approve, operator)
		}},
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
