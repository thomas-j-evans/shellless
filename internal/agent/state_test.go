package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thomas-j-evans/shellless/internal/protocol"
)

func TestReservationSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	state, err := OpenState(path, true)
	if err != nil {
		t.Fatal(err)
	}
	const epoch, policy = "00000000000000000001", "first"
	if err := state.bindPolicy("realm", "endpoint", epoch, policy, "authority-a"); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var workers sync.WaitGroup
	digest := [32]byte{1}
	for range 16 {
		workers.Go(func() {
			first, _, err := state.reserve("request", digest, epoch, policy)
			if err != nil {
				t.Error(err)
			}
			if first {
				wins.Add(1)
			}
		})
	}
	workers.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected one reservation, got %d", wins.Load())
	}
	if first, _, err := state.reserve("interrupted", digest, epoch, policy); err != nil || !first {
		t.Fatalf("failed to reserve interrupted request: %v", err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := (protocol.Receipt{Version: protocol.Version, Realm: "realm", Target: "endpoint", Outcome: "completed"}).Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	receiptDigest, err := protocol.Digest(receipt)
	if err != nil {
		t.Fatal(err)
	}
	link, err := (protocol.AuditLink{Version: 2, Realm: "realm", Target: "endpoint", Receipt: receiptDigest, Sequence: 1}).Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	result, err := json.Marshal(protocol.Result{Receipt: receipt})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.finishAudit("request", digest, result, receipt, link); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	state, err = OpenState(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	if first, stored, err := state.reserve("request", digest, epoch, policy); err != nil || first || !bytes.Equal(stored, result) {
		t.Fatalf("expected stored receipt, got first=%v result=%q err=%v", first, stored, err)
	}
	if first, result, err := state.reserve("interrupted", digest, epoch, policy); err != nil || first || result != nil {
		t.Fatalf("expected indeterminate reservation, got first=%v result=%q err=%v", first, result, err)
	}
	if first, _, err := state.reserve("request", [32]byte{2}, epoch, policy); err == nil || first {
		t.Fatal("reused ID accepted for a different proposal")
	}
	if err := state.bindPolicy("realm", "endpoint", "00000000000000000002", "second", "authority-b"); err != nil {
		t.Fatal(err)
	}
	if err := state.bindPolicy("realm", "endpoint", epoch, policy, "authority-a"); err == nil {
		t.Fatal("obsolete policy was accepted")
	}
	if first, _, err := state.reserve("new", digest, epoch, policy); err == nil || first {
		t.Fatal("obsolete policy reserved a new execution")
	}
	bundle, err := state.AuditBundle()
	if err != nil || len(bundle.Entries) != 1 || bundle.Checkpoint == nil {
		t.Fatalf("audit ledger did not survive restart: bundle=%+v err=%v", bundle, err)
	}
	if err := bundle.Entries[0].Receipt.Verify(pub); err != nil {
		t.Fatalf("stored audit receipt signature invalid after restart: %v", err)
	}
}

func TestPolicyAuthorityRotationRequiresHigherEpoch(t *testing.T) {
	state, err := OpenState(filepath.Join(t.TempDir(), "state.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	const epoch = "00000000000000000004"
	if err := state.bindPolicy("realm", "endpoint", epoch, "policy-digest", "authority-a"); err != nil {
		t.Fatal(err)
	}
	if err := state.bindPolicy("realm", "endpoint", epoch, "policy-digest", "authority-b"); err == nil {
		t.Fatal("authority rotation was accepted without incrementing the policy epoch")
	}
	if err := state.bindPolicy("realm", "endpoint", "00000000000000000005", "next-policy", "authority-b"); err != nil {
		t.Fatalf("authority rotation with a higher epoch failed: %v", err)
	}
	if err := state.bindPolicy("realm", "endpoint", "00000000000000000004", "policy-digest", "authority-a"); err == nil {
		t.Fatal("old authority and policy were accepted after rotation")
	}
}

func TestInvitationConsumptionAndClientKeyAreAtomic(t *testing.T) {
	state, err := OpenState(filepath.Join(t.TempDir(), "state.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()

	secret := []byte("a uniformly random 32 byte test secret")
	hash := sha256.Sum256(secret)
	id := hex.EncodeToString(hash[:])
	key := []byte("ssh-ed25519 test-public-key")
	expires := time.Now().Add(time.Minute).Unix()
	if err := state.CreateInvitation(id, "endpoint", expires); err != nil {
		t.Fatal(err)
	}
	if err := state.ConsumeInvitation(id, "wrong-endpoint", key, time.Now()); err == nil {
		t.Fatal("invitation accepted for another endpoint")
	}
	if found, err := state.HasEnrolledClient(key); err != nil || found {
		t.Fatalf("failed pairing left a client key: found=%v err=%v", found, err)
	}
	if err := state.ConsumeInvitation(id, "endpoint", key, time.Now()); err != nil {
		t.Fatal(err)
	}
	if found, err := state.HasEnrolledClient(key); err != nil || !found {
		t.Fatalf("enrolled client missing: found=%v err=%v", found, err)
	}
	if err := state.ConsumeInvitation(id, "endpoint", []byte("another key"), time.Now()); err == nil {
		t.Fatal("reused invitation was accepted")
	}
	if found, err := state.HasEnrolledClient([]byte("another key")); err != nil || found {
		t.Fatalf("reused invitation stored a key: found=%v err=%v", found, err)
	}

	expiredSecret := []byte("a second uniformly random test secret")
	expiredHash := sha256.Sum256(expiredSecret)
	expiredID := hex.EncodeToString(expiredHash[:])
	if err := state.CreateInvitation(expiredID, "endpoint", time.Now().Add(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := state.ConsumeInvitation(expiredID, "endpoint", []byte("expired key"), time.Now().Add(2*time.Minute)); err == nil {
		t.Fatal("expired invitation was accepted")
	}
	if found, err := state.HasEnrolledClient([]byte("expired key")); err != nil || found {
		t.Fatalf("expired invitation stored a key: found=%v err=%v", found, err)
	}
	if err := state.RevokeEnrolledClient(key); err != nil {
		t.Fatal(err)
	}
	if found, err := state.HasEnrolledClient(key); err != nil || found {
		t.Fatalf("revoked client key remains authorized: found=%v err=%v", found, err)
	}
	if err := state.RevokeEnrolledClient(key); err == nil {
		t.Fatal("revocation of an unknown key unexpectedly succeeded")
	}
}

func TestOpenStateAddsEnrollmentTablesToExistingV1State(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old-state.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE requests (id TEXT PRIMARY KEY, digest BLOB NOT NULL, result BLOB);
		CREATE TABLE policy (epoch TEXT NOT NULL, digest TEXT NOT NULL, realm TEXT NOT NULL, target TEXT NOT NULL);
		INSERT INTO policy VALUES ('00000000000000000001', 'old-digest', 'realm', 'endpoint');`)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	state, err := OpenState(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	id := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := state.CreateInvitation(id, "endpoint", time.Now().Add(time.Minute).Unix()); err != nil {
		t.Fatalf("could not use migrated enrollment tables: %v", err)
	}
	var realm, target, epoch, digest string
	if err := state.db.QueryRow("SELECT realm, target, epoch, digest FROM policy").Scan(&realm, &target, &epoch, &digest); err != nil {
		t.Fatal(err)
	}
	if realm != "realm" || target != "endpoint" || epoch != "00000000000000000001" || digest != "old-digest" {
		t.Fatalf("migration changed v1 policy state: %q %q %q %q", realm, target, epoch, digest)
	}
	if err := state.bindPolicy(realm, target, epoch, digest, "verified-authority"); err != nil {
		t.Fatalf("legacy policy could not bind its verified authority: %v", err)
	}
	var authorityID string
	if err := state.db.QueryRow("SELECT authority_id FROM policy").Scan(&authorityID); err != nil || authorityID != "verified-authority" {
		t.Fatalf("authority binding was not persisted: %q, %v", authorityID, err)
	}
	if err := state.bindPolicy(realm, target, epoch, digest, "unapproved-authority"); err == nil {
		t.Fatal("legacy state accepted a different authority at the same policy epoch")
	}
}
