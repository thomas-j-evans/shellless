// Package authorization evaluates a signed submission against endpoint policy.
package authorization

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/thomas-j-evans/shellless/internal/protocol"
)

const (
	maxTTL                   = 5 * time.Minute
	maxDecisions             = 16
	maxArgumentCount         = 64
	maxArgumentBytes         = 4096
	maxArgumentVectorBytes   = 16 << 10
	maxArgumentOverrideSets  = 8
	maxArgumentOverrideBytes = 32 << 10
	maxExecutablePathBytes   = 4096
	maxExecutableOverrideSet = 8
	maxExecutableOverrideLen = 32 << 10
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
	// An empty list allows any bounded alternate vector when ApprovalOverride is true.
	ArgumentOverrides [][]string `json:"argument_overrides,omitempty"`
	// An empty list allows any valid alternate executable when ApprovalOverride is true.
	ExecutableOverrides []string `json:"executable_overrides,omitempty"`
	Executable          string   `json:"executable,omitempty"`
	RuntimeProfile      string   `json:"runtime_profile,omitempty"`
	TimeoutSeconds      int      `json:"timeout_seconds,omitempty"`
	OutputLimitBytes    int      `json:"output_limit_bytes,omitempty"`
	ReadOnlyPaths       []string `json:"read_only_paths,omitempty"`
	ApprovalOverride    bool     `json:"approval_override,omitempty"`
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
		!AllowsArguments(operation, proposal.Arguments) || !AllowsExecutable(operation, proposal.Executable) ||
		!validOperation(operation) {
		return Authorized{}, errors.New("operation or command denied by endpoint policy")
	}
	operator := p.Operators[proposal.Operator]
	if err := request.Proposal.Verify(operator); err != nil {
		return Authorized{}, fmt.Errorf("operator: %w", err)
	}
	if operation.Quorum < 1 || operation.Quorum > maxDecisions || len(request.Decisions) > maxDecisions ||
		(operation.ApprovalOverride && operation.Quorum < 2) {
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

func validOperation(operation Operation) bool {
	if !validArgumentVector(operation.Arguments) || len(operation.ArgumentOverrides) > maxArgumentOverrideSets ||
		len(operation.ExecutableOverrides) > maxExecutableOverrideSet {
		return false
	}
	var overrideBytes int
	for _, arguments := range operation.ArgumentOverrides {
		if !validArgumentVector(arguments) {
			return false
		}
		for _, argument := range arguments {
			overrideBytes += len(argument)
		}
	}
	if overrideBytes > maxArgumentOverrideBytes ||
		(len(operation.ArgumentOverrides) > 0 && !operation.ApprovalOverride) ||
		(operation.ApprovalOverride && (operation.Quorum < 2 || operation.Executable == "")) {
		return false
	}
	var executableOverrideBytes int
	for _, executable := range operation.ExecutableOverrides {
		if !validExecutablePath(executable) {
			return false
		}
		executableOverrideBytes += len(executable)
	}
	if executableOverrideBytes > maxExecutableOverrideLen ||
		(len(operation.ExecutableOverrides) > 0 && !operation.ApprovalOverride) {
		return false
	}
	if operation.Executable == "" {
		return len(operation.ExecutableOverrides) == 0 && operation.RuntimeProfile == "" && operation.TimeoutSeconds == 0 &&
			operation.OutputLimitBytes == 0 && len(operation.ReadOnlyPaths) == 0
	}
	if !validExecutablePath(operation.Executable) ||
		operation.RuntimeProfile != "readonly-command" || operation.TimeoutSeconds < 1 ||
		operation.TimeoutSeconds > 300 || operation.OutputLimitBytes < 1 || operation.OutputLimitBytes > 16<<10 {
		return false
	}
	for _, path := range operation.ReadOnlyPaths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" ||
			pathOverlaps(path, "/proc") || pathOverlaps(path, "/sys") ||
			pathOverlaps(path, "/dev") || pathOverlaps(path, "/run") || pathOverlaps(path, "/tmp") ||
			pathOverlaps(path, "/etc/shellless") || pathOverlaps(path, "/var/lib/shellless") {
			return false
		}
	}
	return true
}

func validExecutablePath(executable string) bool {
	return len(executable) > 0 && len(executable) <= maxExecutablePathBytes && strings.IndexByte(executable, 0) < 0 &&
		filepath.IsAbs(executable) && filepath.Clean(executable) == executable && executable != "/" &&
		!pathOverlaps(executable, "/proc") && !pathOverlaps(executable, "/sys") &&
		!pathOverlaps(executable, "/dev") && !pathOverlaps(executable, "/run") &&
		!pathOverlaps(executable, "/tmp") && !pathOverlaps(executable, "/etc/shellless") &&
		!pathOverlaps(executable, "/var/lib/shellless")
}

// AllowsArguments checks the policy default vector and approval-authorized
// vectors. If the policy declares no ArgumentOverrides, any bounded vector
// can be proposed and the operation's quorum must approve that exact vector.
func AllowsArguments(operation Operation, arguments []string) bool {
	if slices.Equal(arguments, operation.Arguments) {
		return true
	}
	if !operation.ApprovalOverride || !validArgumentVector(arguments) {
		return false
	}
	if len(operation.ArgumentOverrides) == 0 {
		return true
	}
	return slices.ContainsFunc(operation.ArgumentOverrides, func(allowed []string) bool {
		return slices.Equal(arguments, allowed)
	})
}

// AllowsExecutable checks the policy default and approval-authorized executable
// alternatives. An empty proposal value selects the policy default.
func AllowsExecutable(operation Operation, executable string) bool {
	if executable == "" || executable == operation.Executable {
		return true
	}
	if !operation.ApprovalOverride || operation.Executable == "" || !validExecutablePath(executable) {
		return false
	}
	if len(operation.ExecutableOverrides) == 0 {
		return true
	}
	return slices.Contains(operation.ExecutableOverrides, executable)
}

func validArgumentVector(arguments []string) bool {
	if len(arguments) > maxArgumentCount {
		return false
	}
	total := 0
	for _, argument := range arguments {
		if len(argument) > maxArgumentBytes || strings.IndexByte(argument, 0) >= 0 {
			return false
		}
		total += len(argument)
	}
	return total <= maxArgumentVectorBytes
}

func pathOverlaps(path, boundary string) bool {
	within := func(child, parent string) bool {
		rel, err := filepath.Rel(parent, child)
		return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
	}
	return within(path, boundary) || within(boundary, path)
}

// ValidateOperation checks the policy-declared execution profile and bounds.
func ValidateOperation(operation Operation) error {
	if !validOperation(operation) {
		return errors.New("invalid policy operation or execution bounds")
	}
	return nil
}

func validID(id string) bool {
	decoded, err := hex.DecodeString(id)
	return err == nil && len(decoded) == 16 && hex.EncodeToString(decoded) == id
}
