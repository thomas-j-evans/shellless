// Package authorization evaluates a signed submission against endpoint policy.
package authorization

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/thomas-j-evans/shellless/internal/protocol"
)

const (
	maxTTL       = 5 * time.Minute
	maxDecisions = 16
)

// Policy is a locally provisioned snapshot. Identifiers and key assignments
// are authoritative only within its realm and target.
type Policy struct {
	Realm      string                       `json:"realm"`
	Target     string                       `json:"target"`
	Epoch      uint64                       `json:"epoch"`
	ExpiresAt  int64                        `json:"expires_at"`
	Operators  map[string]ed25519.PublicKey `json:"operators"`
	Approvers  map[string]ed25519.PublicKey `json:"approvers"`
	Operations map[string]Operation         `json:"operations"`
}

type Operation struct {
	Operators []string `json:"operators"`
	Approvers []string `json:"approvers"`
	Quorum    int      `json:"quorum"`
	Arguments []string `json:"arguments"`
}

type Authorized struct {
	Proposal  [32]byte
	Decisions [][32]byte
}

func (p Policy) Digest() (string, error) {
	encoded, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte("shellless/v1/policy\x00"), encoded...))
	return hex.EncodeToString(sum[:]), nil
}

func (p Policy) Authorize(request protocol.Submission, now time.Time) (Authorized, error) {
	proposal := request.Proposal.Body
	if p.Epoch == 0 || p.Realm == "" || p.Target == "" || p.ExpiresAt <= now.Unix() {
		return Authorized{}, errors.New("endpoint policy is invalid or expired")
	}
	digest, err := p.Digest()
	if err != nil {
		return Authorized{}, err
	}
	if proposal.Version != protocol.Version || proposal.Realm != p.Realm ||
		proposal.Target != p.Target || proposal.Policy != digest || !validID(proposal.ID) {
		return Authorized{}, errors.New("proposal version, scope, policy or ID does not match")
	}
	if proposal.IssuedAt <= 0 || proposal.IssuedAt > now.Unix() || proposal.ExpiresAt <= now.Unix() ||
		proposal.ExpiresAt-proposal.IssuedAt > int64(maxTTL/time.Second) {
		return Authorized{}, errors.New("proposal is outside its permitted time window")
	}
	operation, ok := p.Operations[proposal.Operation]
	if !ok || !slices.Contains(operation.Operators, proposal.Operator) ||
		!slices.Equal(proposal.Arguments, operation.Arguments) {
		return Authorized{}, errors.New("operation or arguments denied by endpoint policy")
	}
	operator := p.Operators[proposal.Operator]
	if err := request.Proposal.Verify(operator); err != nil {
		return Authorized{}, fmt.Errorf("operator: %w", err)
	}
	if operation.Quorum < 1 || operation.Quorum > maxDecisions || len(request.Decisions) > maxDecisions {
		return Authorized{}, errors.New("invalid approval count or quorum")
	}
	proposalDigest, err := protocol.Digest(request.Proposal)
	if err != nil {
		return Authorized{}, err
	}
	keys := map[[32]byte]bool{sha256.Sum256(operator): true}
	result := Authorized{Proposal: proposalDigest}
	for _, signed := range request.Decisions {
		decision := signed.Body
		if decision.Version != protocol.Version || decision.Proposal != proposalDigest ||
			decision.Approver == proposal.Operator || !slices.Contains(operation.Approvers, decision.Approver) {
			return Authorized{}, errors.New("decision is outside the proposal or approver scope")
		}
		key := p.Approvers[decision.Approver]
		if err := signed.Verify(key); err != nil {
			return Authorized{}, fmt.Errorf("approver: %w", err)
		}
		keyID := sha256.Sum256(key)
		if keys[keyID] {
			return Authorized{}, errors.New("approval key is duplicated or belongs to the operator")
		}
		keys[keyID] = true
		if decision.Choice != protocol.Approve {
			return Authorized{}, errors.New("proposal rejected or decision is invalid")
		}
		decisionDigest, err := protocol.Digest(signed)
		if err != nil {
			return Authorized{}, err
		}
		result.Decisions = append(result.Decisions, decisionDigest)
	}
	if len(result.Decisions) < operation.Quorum {
		return Authorized{}, errors.New("insufficient independent approvals")
	}
	return result, nil
}

func validID(id string) bool {
	decoded, err := hex.DecodeString(id)
	return err == nil && len(decoded) == 16 && hex.EncodeToString(decoded) == id
}
