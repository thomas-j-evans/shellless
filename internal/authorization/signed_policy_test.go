package authorization

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestSignedPolicyAuthorityAndTampering(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy := Policy{
		Realm: "lab", Target: "host", Epoch: 4, ExpiresAt: 1000,
		Operations: map[string]Operation{"uptime": {Operators: []string{"alice"}, Approvers: []string{"bob"}, Quorum: 1}},
	}
	signed, err := SignPolicy(policy, private)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := signed.Verify(public)
	if err != nil || verified.Target != policy.Target {
		t.Fatalf("signed policy did not verify: %+v, %v", verified, err)
	}
	if _, err := signed.Verify(otherPublic); err == nil {
		t.Fatal("policy verified under a different authority")
	}
	modified := signed
	modified.Policy.Epoch++
	if _, err := modified.Verify(public); err == nil {
		t.Fatal("modified policy verified under the original signature")
	}
	modified = signed
	modified.Signature = append([]byte(nil), signed.Signature...)
	modified.Signature[0] ^= 1
	if _, err := modified.Verify(public); err == nil {
		t.Fatal("modified policy signature was accepted")
	}
}

func TestSignedPolicyCanRotateAuthorityWithoutChangingPolicyDigest(t *testing.T) {
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy := Policy{Realm: "lab", Target: "host", Epoch: 5, ExpiresAt: 1000}
	oldDocument, err := SignPolicy(policy, oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	newDocument, err := SignPolicy(policy, newPrivate)
	if err != nil {
		t.Fatal(err)
	}
	oldID, err := AuthorityID(oldPublic)
	if err != nil {
		t.Fatal(err)
	}
	newID, err := AuthorityID(newPublic)
	if err != nil {
		t.Fatal(err)
	}
	if oldID == newID {
		t.Fatal("rotated authorities have the same persisted identity")
	}
	if _, err := oldDocument.Verify(newPublic); err == nil {
		t.Fatal("old policy signature verified under the replacement authority")
	}
	if verified, err := newDocument.Verify(newPublic); err != nil || verified.Epoch != policy.Epoch {
		t.Fatalf("replacement authority did not verify the re-signed policy: %+v, %v", verified, err)
	}
}
