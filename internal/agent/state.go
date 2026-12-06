package agent

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"time"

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
			realm TEXT NOT NULL, target TEXT NOT NULL);
			CREATE TABLE enrollment_invitations (
				id TEXT PRIMARY KEY, endpoint_id TEXT NOT NULL,
				expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0
			);
			CREATE TABLE enrolled_clients (
				public_key BLOB PRIMARY KEY, enrolled_at INTEGER NOT NULL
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
	// Additive migration for v1 state databases: request replay and policy
	// binding tables are unchanged, and enrollment data remains in this same
	// SQLite transaction domain.
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS enrollment_invitations (
		id TEXT PRIMARY KEY, endpoint_id TEXT NOT NULL,
		expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0
	); CREATE TABLE IF NOT EXISTS enrolled_clients (
		public_key BLOB PRIMARY KEY, enrolled_at INTEGER NOT NULL
	);`)
	return err
}

func (s *State) Close() error { return s.db.Close() }

func (s *State) bindPolicy(realm, target, epoch, digest string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var oldRealm, oldTarget, oldEpoch, oldDigest string
	switch err := tx.QueryRow("SELECT realm, target, epoch, digest FROM policy").
		Scan(&oldRealm, &oldTarget, &oldEpoch, &oldDigest); {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.Exec("INSERT INTO policy VALUES (?, ?, ?, ?)", epoch, digest, realm, target); err != nil {
			return err
		}
	case err != nil:
		return err
	case oldRealm != realm || oldTarget != target || epoch < oldEpoch || (epoch == oldEpoch && digest != oldDigest):
		return errors.New("policy rollback or state belongs to a different endpoint")
	case epoch > oldEpoch:
		if _, err := tx.Exec("UPDATE policy SET epoch=?, digest=?", epoch, digest); err != nil {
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

func (s *State) finish(id string, digest [32]byte, receipt []byte) error {
	result, err := s.db.Exec("UPDATE requests SET result=? WHERE id=? AND digest=? AND result IS NULL",
		receipt, id, digest[:])
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("could not finalize reservation")
	}
	return nil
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
