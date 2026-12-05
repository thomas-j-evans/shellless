package agent

import (
	"bytes"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"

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
			realm TEXT NOT NULL, target TEXT NOT NULL);`)
		return err
	}
	var count int
	if err := db.QueryRow("SELECT count(*) FROM requests WHERE 0").Scan(&count); err != nil {
		return err
	}
	return db.QueryRow("SELECT count(*) FROM policy WHERE 0").Scan(&count)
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
