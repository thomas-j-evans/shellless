package agent

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/thomas-j-evans/shellless/internal/protocol"
	_ "modernc.org/sqlite"
)

type State struct {
	db *sql.DB
}

func OpenState(path string, initialize bool) (*State, error) {
	if initialize {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		if err := file.Close(); err != nil {
			return nil, err
		}
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	location := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_pragma=synchronous(FULL)&_pragma=busy_timeout(1000)"}
	db, err := sql.Open("sqlite", location.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := prepare(db, initialize); err != nil {
		db.Close()
		return nil, err
	}
	return &State{db: db}, nil
}

func prepare(db *sql.DB, initialize bool) error {
	if initialize {
		_, err := db.Exec(`CREATE TABLE requests (
			id TEXT PRIMARY KEY, digest BLOB NOT NULL, result BLOB
		); CREATE TABLE policy (epoch TEXT NOT NULL, digest TEXT NOT NULL,
			realm TEXT NOT NULL, target TEXT NOT NULL, authority_id TEXT NOT NULL);
			CREATE TABLE enrollment_invitations (
				id TEXT PRIMARY KEY, endpoint_id TEXT NOT NULL,
				expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0
			);
			CREATE TABLE enrolled_clients (
				public_key BLOB PRIMARY KEY, enrolled_at INTEGER NOT NULL
			);
			CREATE TABLE audit_receipts (
				sequence INTEGER PRIMARY KEY, digest BLOB NOT NULL UNIQUE,
				previous BLOB NOT NULL, receipt_digest BLOB NOT NULL UNIQUE,
				receipt BLOB NOT NULL, link BLOB NOT NULL
			);`)
		return err
	}
	var count int
	if err := db.QueryRow("SELECT count(*) FROM requests WHERE 0").Scan(&count); err != nil {
		return err
	}
	if err := db.QueryRow("SELECT count(*) FROM policy WHERE 0").Scan(&count); err != nil {
		return err
	}
	rows, err := db.Query("PRAGMA table_info(policy)")
	if err != nil {
		return err
	}
	hasAuthorityID := false
	for rows.Next() {
		var index, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return err
		}
		if name == "authority_id" {
			hasAuthorityID = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !hasAuthorityID {
		if _, err := db.Exec("ALTER TABLE policy ADD COLUMN authority_id TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	// Additive migration for v1 state databases: request replay and policy
	// binding data, including the authority fingerprint, remain in this same
	// SQLite transaction domain.
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS enrollment_invitations (
		id TEXT PRIMARY KEY, endpoint_id TEXT NOT NULL,
		expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0
	); CREATE TABLE IF NOT EXISTS enrolled_clients (
		public_key BLOB PRIMARY KEY, enrolled_at INTEGER NOT NULL
	); CREATE TABLE IF NOT EXISTS audit_receipts (
		sequence INTEGER PRIMARY KEY, digest BLOB NOT NULL UNIQUE,
		previous BLOB NOT NULL, receipt_digest BLOB NOT NULL UNIQUE,
		receipt BLOB NOT NULL, link BLOB NOT NULL
	);`)
	return err
}

func (s *State) Close() error { return s.db.Close() }

func (s *State) bindPolicy(realm, target, epoch, digest, authorityID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var oldRealm, oldTarget, oldEpoch, oldDigest, oldAuthorityID string
	switch err := tx.QueryRow("SELECT realm, target, epoch, digest, authority_id FROM policy").
		Scan(&oldRealm, &oldTarget, &oldEpoch, &oldDigest, &oldAuthorityID); {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.Exec(`INSERT INTO policy (epoch, digest, realm, target, authority_id)
			VALUES (?, ?, ?, ?, ?)`, epoch, digest, realm, target, authorityID); err != nil {
			return err
		}
	case err != nil:
		return err
	case oldRealm != realm || oldTarget != target || epoch < oldEpoch ||
		(epoch == oldEpoch && (digest != oldDigest || (oldAuthorityID != "" && authorityID != oldAuthorityID))):
		return errors.New("policy rollback or state belongs to a different endpoint")
	case epoch > oldEpoch:
		if _, err := tx.Exec("UPDATE policy SET epoch=?, digest=?, authority_id=?", epoch, digest, authorityID); err != nil {
			return err
		}
	case oldAuthorityID == "":
		// Bind legacy state to the verified authority on first signed-policy load.
		if _, err := tx.Exec("UPDATE policy SET authority_id=?", authorityID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// reserve commits the proposal ID before allowing a diagnostic to run.
func (s *State) reserve(id string, digest [32]byte, epoch, policyDigest string) (bool, []byte, error) {
	result, err := s.db.Exec(`INSERT INTO requests (id, digest)
		SELECT ?, ? FROM policy WHERE epoch=? AND digest=? ON CONFLICT(id) DO NOTHING`, id, digest[:], epoch, policyDigest)
	if err != nil {
		return false, nil, err
	}
	count, err := result.RowsAffected()
	if err != nil || count == 1 {
		return count == 1, nil, err
	}
	var original, receipt []byte
	if err := s.db.QueryRow("SELECT digest, result FROM requests WHERE id=?", id).Scan(&original, &receipt); err != nil {
		return false, nil, err
	}
	if !bytes.Equal(original, digest[:]) {
		return false, nil, errors.New("request ID belongs to another proposal")
	}
	return false, receipt, nil
}

func (s *State) nextAuditSequence() (uint64, []byte, error) {
	var sequence int64
	var previous []byte
	err := s.db.QueryRow("SELECT sequence, digest FROM audit_receipts ORDER BY sequence DESC LIMIT 1").Scan(&sequence, &previous)
	if errors.Is(err, sql.ErrNoRows) {
		return 1, nil, nil
	}
	if err != nil || sequence < 1 {
		return 0, nil, errors.New("audit ledger is unavailable")
	}
	if sequence == int64(^uint64(0)>>1) {
		return 0, nil, errors.New("audit sequence is exhausted")
	}
	return uint64(sequence + 1), append([]byte(nil), previous...), nil
}

func (s *State) finishAudit(id string, proposalDigest [32]byte, result []byte, receipt protocol.Signed[protocol.Receipt], link protocol.Signed[protocol.AuditLink]) error {
	sequence := link.Body.Sequence
	previous := link.Body.Previous
	if sequence == 0 || sequence > uint64(^uint64(0)>>1) || link.Body.Version != 2 ||
		(sequence == 1 && len(previous) != 0) || (sequence > 1 && len(previous) != sha256.Size) {
		return errors.New("invalid receipt audit sequence")
	}
	receiptDigest, err := protocol.Digest(receipt)
	if err != nil {
		return err
	}
	if link.Body.Receipt != receiptDigest || link.Body.Realm != receipt.Body.Realm ||
		link.Body.Target != receipt.Body.Target {
		return errors.New("audit link does not match its receipt")
	}
	digest, err := protocol.Digest(link)
	if err != nil {
		return err
	}
	encodedReceipt, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	var storedResult protocol.Result
	if err := json.Unmarshal(result, &storedResult); err != nil {
		return errors.New("request result is invalid")
	}
	storedDigest, err := protocol.Digest(storedResult.Receipt)
	if err != nil || storedDigest != receiptDigest {
		return errors.New("request result does not contain the committed receipt")
	}
	encodedLink, err := json.Marshal(link)
	if err != nil {
		return err
	}
	storedPrevious := previous
	if storedPrevious == nil {
		storedPrevious = []byte{}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current int64
	var head []byte
	err = tx.QueryRow("SELECT sequence, digest FROM audit_receipts ORDER BY sequence DESC LIMIT 1").Scan(&current, &head)
	if errors.Is(err, sql.ErrNoRows) {
		current, head, err = 0, nil, nil
	}
	if err != nil || sequence != uint64(current+1) || !bytes.Equal(previous, head) {
		return errors.New("audit ledger changed before receipt commit")
	}
	if _, err := tx.Exec("INSERT INTO audit_receipts(sequence,digest,previous,receipt_digest,receipt,link) VALUES(?,?,?,?,?,?)",
		sequence, digest[:], storedPrevious, receiptDigest[:], encodedReceipt, encodedLink); err != nil {
		return err
	}
	updated, err := tx.Exec("UPDATE requests SET result=? WHERE id=? AND digest=? AND result IS NULL", result, id, proposalDigest[:])
	if err != nil {
		return err
	}
	count, err := updated.RowsAffected()
	if err != nil || count != 1 {
		return errors.New("could not finalize request with audit receipt")
	}
	return tx.Commit()
}

func (s *State) AuditBundle() (protocol.AuditBundle, error) {
	rows, err := s.db.Query("SELECT receipt,link FROM audit_receipts ORDER BY sequence")
	if err != nil {
		return protocol.AuditBundle{}, err
	}
	defer rows.Close()
	bundle := protocol.AuditBundle{Version: protocol.AuditBundleVersion}
	for rows.Next() {
		var encodedReceipt, encodedLink []byte
		if err := rows.Scan(&encodedReceipt, &encodedLink); err != nil {
			return protocol.AuditBundle{}, err
		}
		var entry protocol.AuditEntry
		if err := json.Unmarshal(encodedReceipt, &entry.Receipt); err != nil {
			return protocol.AuditBundle{}, errors.New("audit ledger contains an invalid receipt")
		}
		if err := json.Unmarshal(encodedLink, &entry.Link); err != nil {
			return protocol.AuditBundle{}, errors.New("audit ledger contains an invalid link")
		}
		bundle.Entries = append(bundle.Entries, entry)
	}
	if err := rows.Err(); err != nil {
		return protocol.AuditBundle{}, err
	}
	if len(bundle.Entries) > 0 {
		checkpoint := bundle.Entries[len(bundle.Entries)-1].Link
		bundle.Checkpoint = &checkpoint
	}
	return bundle, nil
}

func (s *State) AuditLinkForReceipt(receipt protocol.Signed[protocol.Receipt]) (*protocol.Signed[protocol.AuditLink], error) {
	digest, err := protocol.Digest(receipt)
	if err != nil {
		return nil, err
	}
	var encoded []byte
	if err := s.db.QueryRow("SELECT link FROM audit_receipts WHERE receipt_digest=?", digest[:]).Scan(&encoded); err != nil {
		return nil, err
	}
	var link protocol.Signed[protocol.AuditLink]
	if err := json.Unmarshal(encoded, &link); err != nil {
		return nil, errors.New("audit ledger contains an invalid link")
	}
	return &link, nil
}

// CreateInvitation stores only the SHA-256 identifier of a uniformly random
// invitation secret. The endpoint and expiration are bound to that ID.
func (s *State) CreateInvitation(id, endpointID string, expiresAt int64) error {
	decoded, err := hex.DecodeString(id)
	if err != nil || len(decoded) != 32 || endpointID == "" || expiresAt <= time.Now().Unix() {
		return errors.New("invalid enrollment invitation")
	}
	_, err = s.db.Exec("INSERT INTO enrollment_invitations (id, endpoint_id, expires_at) VALUES (?, ?, ?)",
		id, endpointID, expiresAt)
	return err
}

// ConsumeInvitation atomically consumes an unused, unexpired invitation and
// enrolls its client key. A failed transaction leaves neither change visible.
func (s *State) ConsumeInvitation(id, endpointID string, publicKey []byte, now time.Time) error {
	decoded, err := hex.DecodeString(id)
	if err != nil || len(decoded) != 32 || endpointID == "" || len(publicKey) == 0 || len(publicKey) > 4096 {
		return errors.New("invalid enrollment data")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var storedEndpoint string
	var expiresAt int64
	var consumed bool
	if err := tx.QueryRow(`SELECT endpoint_id, expires_at, consumed FROM enrollment_invitations WHERE id=?`, id).
		Scan(&storedEndpoint, &expiresAt, &consumed); err != nil {
		return errors.New("unknown enrollment invitation")
	}
	if storedEndpoint != endpointID || expiresAt <= now.Unix() || consumed {
		return errors.New("enrollment invitation is expired, consumed or for another endpoint")
	}
	if _, err := tx.Exec(`INSERT INTO enrolled_clients (public_key, enrolled_at) VALUES (?, ?)`, publicKey, now.Unix()); err != nil {
		return errors.New("client key is already enrolled or could not be stored")
	}
	result, err := tx.Exec(`UPDATE enrollment_invitations SET consumed=1 WHERE id=? AND consumed=0`, id)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("enrollment invitation was consumed concurrently")
	}
	return tx.Commit()
}

func (s *State) HasEnrolledClient(publicKey []byte) (bool, error) {
	var found int
	err := s.db.QueryRow("SELECT 1 FROM enrolled_clients WHERE public_key=?", publicKey).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *State) EnrolledClientKeys() ([][]byte, error) {
	rows, err := s.db.Query("SELECT public_key FROM enrolled_clients ORDER BY enrolled_at, public_key")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys [][]byte
	for rows.Next() {
		var key []byte
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		keys = append(keys, append([]byte(nil), key...))
	}
	return keys, rows.Err()
}

func (s *State) RevokeEnrolledClient(publicKey []byte) error {
	if len(publicKey) == 0 || len(publicKey) > 4096 {
		return errors.New("invalid client public key")
	}
	result, err := s.db.Exec("DELETE FROM enrolled_clients WHERE public_key=?", publicKey)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("enrolled client key was not found")
	}
	return nil
}
