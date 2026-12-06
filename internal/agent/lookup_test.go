package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/thomas-j-evans/shellless/internal/authorization"
	"github.com/thomas-j-evans/shellless/internal/protocol"
)

func TestLookupExpiredProposalRequiresFreshOperatorProof(t *testing.T) {
	now := time.Now()
	operator, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, unrelated, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policyAuthority, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy := authorization.Policy{
		Realm: "lab", Target: "host", Epoch: 1, ExpiresAt: now.Add(time.Hour).Unix(),
		Operators: map[string]ed25519.PublicKey{"operator": operator},
	}
	state, err := OpenState(filepath.Join(t.TempDir(), "state.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	handler, err := NewHandler(state, policy, policyAuthority, unrelated)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := (protocol.Proposal{
		Version: protocol.Version, ID: "00000000000000000000000000000001", Realm: policy.Realm,
		Target: policy.Target, Operator: "operator", Operation: "uptime", Policy: handler.digest,
		IssuedAt: now.Add(-2 * time.Minute).Unix(), ExpiresAt: now.Add(-time.Minute).Unix(),
	}).Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := protocol.Digest(proposal)
	if err != nil {
		t.Fatal(err)
	}
	first, _, err := state.reserve(proposal.Body.ID, digest, handler.epoch, handler.digest)
	if err != nil || !first {
		t.Fatalf("reserve: %v", err)
	}
	result, err := handler.diagnose(proposal.Body, authorization.Authorized{Proposal: digest}, authorization.Operation{})
	if err != nil {
		t.Fatal(err)
	}
	finalized, link, err := handler.finalize(proposal.Body.ID, digest, result)
	if err != nil {
		t.Fatal(err)
	}
	if link.Body.Sequence != 1 || link.Body.Receipt == ([32]byte{}) {
		t.Fatalf("unexpected initial audit link: %+v", link.Body)
	}
	bundle, err := state.AuditBundle()
	if err != nil || len(bundle.Entries) != 1 || bundle.Checkpoint == nil {
		t.Fatalf("audit export: entries=%d checkpoint=%v err=%v", len(bundle.Entries), bundle.Checkpoint != nil, err)
	}
	storedReceiptDigest, err := protocol.Digest(bundle.Entries[0].Receipt)
	if err != nil {
		t.Fatal(err)
	}
	finalizedReceiptDigest, err := protocol.Digest(finalized.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	storedLinkDigest, err := protocol.Digest(bundle.Entries[0].Link)
	if err != nil {
		t.Fatal(err)
	}
	linkDigest, err := protocol.Digest(link)
	if err != nil {
		t.Fatal(err)
	}
	if storedReceiptDigest != finalizedReceiptDigest || storedLinkDigest != linkDigest {
		t.Fatal("exported audit entry did not match the committed result")
	}
	for _, tt := range []struct {
		name      string
		challenge string
		key       ed25519.PrivateKey
		want      bool
	}{
		{"expired proposal with fresh proof", "fresh", key, true},
		{"replayed proof", "old", key, false},
		{"unrelated key", "fresh", unrelated, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proof, err := (protocol.Lookup{
				Version: protocol.Version, Challenge: tt.challenge, Proposal: digest,
			}).Sign(tt.key)
			if err != nil {
				t.Fatal(err)
			}
			response := handler.lookup(protocol.LookupRequest{Proposal: proposal, Proof: proof}, "fresh", now)
			if (response.Result != nil) != tt.want {
				t.Fatalf("unexpected lookup response %+v", response)
			}
		})
	}
	proof, err := (protocol.Lookup{Version: protocol.Version, Challenge: "fresh", Proposal: digest}).Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	policy.Epoch++
	policy.Operators = nil
	updated, err := NewHandler(state, policy, policyAuthority, unrelated)
	if err != nil {
		t.Fatal(err)
	}
	query := protocol.LookupRequest{Proposal: proposal, Proof: proof}
	if response := updated.lookup(query, "fresh", now); response.Result != nil {
		t.Fatal("revoked operator recovered the receipt")
	}
	if response := handler.lookup(query, "fresh", now); response.Result != nil {
		t.Fatal("obsolete policy served a receipt")
	}
}
