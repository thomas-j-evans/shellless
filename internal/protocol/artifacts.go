package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
)

// Proposal describes an operation identified and configured by endpoint policy.
// All timestamps are integer Unix seconds.
type Proposal struct {
	Version   int    `json:"version"`
	ID        string `json:"id"`
	Realm     string `json:"realm"`
	Target    string `json:"target"`
	Operator  string `json:"operator"`
	Policy    string `json:"policy"`
	Operation string `json:"operation"`
	// Empty selects the operation's policy executable; a nonempty value is an approved alternate.
	Executable string   `json:"executable,omitempty"`
	Arguments  []string `json:"arguments"`
	IssuedAt   int64    `json:"issued_at"`
	ExpiresAt  int64    `json:"expires_at"`
}

func (Proposal) kind() string { return "proposal" }

const (
	Approve = "approve"
	Reject  = "reject"
)

type Decision struct {
	Version  int      `json:"version"`
	Proposal [32]byte `json:"proposal"`
	Approver string   `json:"approver"`
	Choice   string   `json:"choice"`
}

func (Decision) kind() string { return "decision" }

type Receipt struct {
	Version     int        `json:"version"`
	Realm       string     `json:"realm"`
	Target      string     `json:"target"`
	Proposal    [32]byte   `json:"proposal"`
	Decisions   [][32]byte `json:"decisions"`
	Outcome     string     `json:"outcome"`
	ExitCode    *int       `json:"exit_code"`
	CompletedAt int64      `json:"completed_at"`
	Stdout      [32]byte   `json:"stdout"`
	Stderr      [32]byte   `json:"stderr"`
	Truncated   bool       `json:"truncated"`
}

// AuditLink adds sequence and hash-chain metadata without changing the v1
// receipt's signed representation. The link signs the digest of its receipt.
type AuditLink struct {
	Version  int      `json:"version"`
	Realm    string   `json:"realm"`
	Target   string   `json:"target"`
	Receipt  [32]byte `json:"receipt"`
	Sequence uint64   `json:"sequence"`
	Previous []byte   `json:"previous,omitempty"`
}

func (AuditLink) kind() string { return "audit-link" }

type AuditEntry struct {
	Receipt Signed[Receipt]   `json:"receipt"`
	Link    Signed[AuditLink] `json:"link"`
}

// AuditBundle contains an exportable receipt chain and its final signed link
// checkpoint. Keep the checkpoint outside the agent state as well.
const AuditBundleVersion = 2

type AuditBundle struct {
	Version    int                `json:"version"`
	Entries    []AuditEntry       `json:"entries"`
	Checkpoint *Signed[AuditLink] `json:"checkpoint,omitempty"`
}

func (Receipt) kind() string { return "receipt" }

type Submission struct {
	Proposal  Signed[Proposal]   `json:"proposal"`
	Decisions []Signed[Decision] `json:"decisions"`
}

func NewRequestID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (p Proposal) Sign(key ed25519.PrivateKey) (Signed[Proposal], error) {
	return sign(key, p)
}

func (p Signed[T]) Verify(key ed25519.PublicKey) error {
	return verify(key, p)
}

func (d Decision) Sign(key ed25519.PrivateKey) (Signed[Decision], error) {
	if d.Choice != Approve && d.Choice != Reject {
		return Signed[Decision]{}, errors.New("invalid approval decision")
	}
	return sign(key, d)
}

func (r Receipt) Sign(key ed25519.PrivateKey) (Signed[Receipt], error) {
	return sign(key, r)
}

func (l AuditLink) Sign(key ed25519.PrivateKey) (Signed[AuditLink], error) {
	return sign(key, l)
}
