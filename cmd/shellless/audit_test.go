package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/thomas-j-evans/shellless/internal/protocol"
)

func TestAuditBundleVerifiesAndDetectsGaps(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entries := make([]protocol.AuditEntry, 3)
	var previous []byte
	for i := range entries {
		receipt, err := (protocol.Receipt{
			Version: protocol.Version, Realm: "lab", Target: "host", Outcome: "completed", CompletedAt: int64(i + 10),
		}).Sign(private)
		if err != nil {
			t.Fatal(err)
		}
		receiptDigest, err := protocol.Digest(receipt)
		if err != nil {
			t.Fatal(err)
		}
		link, err := (protocol.AuditLink{
			Version: 2, Realm: "lab", Target: "host", Receipt: receiptDigest,
			Sequence: uint64(i + 1), Previous: previous,
		}).Sign(private)
		if err != nil {
			t.Fatal(err)
		}
		entries[i] = protocol.AuditEntry{Receipt: receipt, Link: link}
		linkDigest, err := protocol.Digest(link)
		if err != nil {
			t.Fatal(err)
		}
		previous = linkDigest[:]
	}
	checkpoint := entries[2].Link
	bundle := protocol.AuditBundle{Version: protocol.AuditBundleVersion, Entries: entries, Checkpoint: &checkpoint}
	if count, sequence, err := verifyAuditBundle(bundle, nil, public); err != nil || count != 3 || sequence != 3 {
		t.Fatalf("full chain: count=%d sequence=%d err=%v", count, sequence, err)
	}

	missing := bundle
	missing.Entries = []protocol.AuditEntry{entries[0], entries[2]}
	if _, _, err := verifyAuditBundle(missing, nil, public); err == nil {
		t.Fatal("chain with a missing receipt was accepted")
	}

	anchor := entries[0].Link
	suffix := protocol.AuditBundle{Version: protocol.AuditBundleVersion, Entries: entries[1:], Checkpoint: &checkpoint}
	if count, sequence, err := verifyAuditBundle(suffix, &anchor, public); err != nil || count != 2 || sequence != 3 {
		t.Fatalf("checkpoint suffix: count=%d sequence=%d err=%v", count, sequence, err)
	}

	badLink := entries[2].Link
	badLink.Body.Previous = make([]byte, 32)
	badLink, err = badLink.Body.Sign(private)
	if err != nil {
		t.Fatal(err)
	}
	broken := protocol.AuditBundle{
		Version:    protocol.AuditBundleVersion,
		Entries:    []protocol.AuditEntry{entries[0], entries[1], {Receipt: entries[2].Receipt, Link: badLink}},
		Checkpoint: &badLink,
	}
	if _, _, err := verifyAuditBundle(broken, nil, public); err == nil {
		t.Fatal("broken previous-link digest was accepted")
	}
}

func TestAuditBundleVerifiesAcrossReceiptKeyRotation(t *testing.T) {
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entries := make([]protocol.AuditEntry, 4)
	var previous []byte
	for i := range entries {
		private := oldPrivate
		if i >= 2 {
			private = newPrivate
		}
		receipt, err := (protocol.Receipt{
			Version: protocol.Version, Realm: "lab", Target: "host", Outcome: "completed", CompletedAt: int64(i + 10),
		}).Sign(private)
		if err != nil {
			t.Fatal(err)
		}
		receiptDigest, err := protocol.Digest(receipt)
		if err != nil {
			t.Fatal(err)
		}
		link, err := (protocol.AuditLink{
			Version: 2, Realm: "lab", Target: "host", Receipt: receiptDigest,
			Sequence: uint64(i + 1), Previous: previous,
		}).Sign(private)
		if err != nil {
			t.Fatal(err)
		}
		entries[i] = protocol.AuditEntry{Receipt: receipt, Link: link}
		linkDigest, err := protocol.Digest(link)
		if err != nil {
			t.Fatal(err)
		}
		previous = linkDigest[:]
	}
	checkpoint := entries[3].Link
	bundle := protocol.AuditBundle{Version: protocol.AuditBundleVersion, Entries: entries, Checkpoint: &checkpoint}
	schedule := auditKeySchedule{
		initial:     oldPublic,
		transitions: []auditKeyTransition{{first: 3, key: newPublic}},
	}
	if count, sequence, err := verifyAuditBundleWithKeys(bundle, nil, schedule); err != nil || count != 4 || sequence != 4 {
		t.Fatalf("rotated chain: count=%d sequence=%d err=%v", count, sequence, err)
	}
	anchor := entries[1].Link
	suffix := protocol.AuditBundle{Version: protocol.AuditBundleVersion, Entries: entries[2:], Checkpoint: &checkpoint}
	if count, sequence, err := verifyAuditBundleWithKeys(suffix, &anchor, schedule); err != nil || count != 2 || sequence != 4 {
		t.Fatalf("rotated checkpoint suffix: count=%d sequence=%d err=%v", count, sequence, err)
	}
	wrongBoundary := auditKeySchedule{
		initial:     oldPublic,
		transitions: []auditKeyTransition{{first: 4, key: newPublic}},
	}
	if _, _, err := verifyAuditBundleWithKeys(bundle, nil, wrongBoundary); err == nil {
		t.Fatal("chain with an incorrect key-rotation boundary was accepted")
	}
}
