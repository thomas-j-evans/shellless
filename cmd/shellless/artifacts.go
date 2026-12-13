package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"

	"os"
	"slices"
	"time"

	"github.com/thomas-j-evans/shellless/internal/authorization"
	"github.com/thomas-j-evans/shellless/internal/localfiles"
	"github.com/thomas-j-evans/shellless/internal/protocol"
)

func propose(args []string) error {
	flags := flag.NewFlagSet("propose", flag.ContinueOnError)
	policyPath := flags.String("policy", "", "endpoint policy snapshot")
	authorityPath := flags.String("policy-authority-key", "", "trusted policy authority Ed25519 public key")
	keyPath := flags.String("key", "", "operator Ed25519 private key")
	operator := flags.String("operator", "", "operator ID")
	executable := flags.String("executable", "", "explicit approval-authorized executable override")
	argumentsJSON := flags.String("arguments-json", "", "explicit JSON string array for an approval-authorized argument override")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *operator == "" || *keyPath == "" || *policyPath == "" || *authorityPath == "" || flags.NArg() != 1 {
		return errors.New("usage: shellless propose [-executable PATH] [-arguments-json JSON_ARRAY] -policy SIGNED_FILE -policy-authority-key PUBLIC_KEY -key PRIVATE_KEY -operator ID OPERATION")
	}
	policy, err := localfiles.LoadSignedPolicy(*policyPath, *authorityPath)
	if err != nil {
		return err
	}
	key, err := localfiles.SigningKey(*keyPath)
	if err != nil {
		return err
	}
	operation, ok := policy.Operations[flags.Arg(0)]
	if !ok || !slices.Contains(operation.Operators, *operator) || authorization.ValidateOperation(operation) != nil {
		return errors.New("operation unavailable to operator")
	}
	if !key.Public().(ed25519.PublicKey).Equal(policy.Operators[*operator]) {
		return errors.New("operator key does not match policy")
	}
	requestArguments := operation.Arguments
	if *argumentsJSON != "" {
		var decoded []string
		if err := json.Unmarshal([]byte(*argumentsJSON), &decoded); err != nil || decoded == nil {
			return errors.New("-arguments-json must be a JSON string array")
		}
		requestArguments = decoded
	}
	if !authorization.AllowsArguments(operation, requestArguments) || !authorization.AllowsExecutable(operation, *executable) {
		return errors.New("executable or argument vector is not permitted by endpoint policy")
	}
	digest, err := policy.Digest()
	if err != nil {
		return err
	}
	id, err := protocol.NewRequestID()
	if err != nil {
		return err
	}
	now := time.Now()
	proposal, err := (protocol.Proposal{
		Version: protocol.Version, ID: id, Realm: policy.Realm, Target: policy.Target,
		Operator: *operator, Policy: digest, Operation: flags.Arg(0), Executable: *executable, Arguments: requestArguments,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(2 * time.Minute).Unix(),
	}).Sign(key)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(proposal)
}

func decide(choice string, args []string) error {
	flags := flag.NewFlagSet(choice, flag.ContinueOnError)
	policyPath := flags.String("policy", "", "endpoint policy snapshot")
	authorityPath := flags.String("policy-authority-key", "", "trusted policy authority Ed25519 public key")
	keyPath := flags.String("key", "", "approver Ed25519 private key")
	approver := flags.String("approver", "", "approver ID")
	expect := flags.String("digest", "", "proposal digest from inspect")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *approver == "" || *keyPath == "" || *policyPath == "" || *authorityPath == "" || *expect == "" || flags.NArg() != 1 {
		return fmt.Errorf("usage: shellless %s -policy SIGNED_FILE -policy-authority-key PUBLIC_KEY -key PRIVATE_KEY -approver ID -digest HEX PROPOSAL", choice)
	}
	policy, err := localfiles.LoadSignedPolicy(*policyPath, *authorityPath)
	if err != nil {
		return err
	}
	proposal, digest, err := loadProposal(flags.Arg(0))
	if err != nil {
		return err
	}
	if *expect != fmt.Sprintf("%x", digest) {
		return errors.New("proposal digest does not match the inspected proposal")
	}
	policyDigest, err := policy.Digest()
	if err != nil {
		return err
	}
	if proposal.Body.Policy != policyDigest || proposal.Body.Realm != policy.Realm || proposal.Body.Target != policy.Target {
		return errors.New("proposal does not match endpoint policy")
	}
	if err := proposal.Verify(policy.Operators[proposal.Body.Operator]); err != nil {
		return err
	}
	operation, ok := policy.Operations[proposal.Body.Operation]
	if !ok || !slices.Contains(operation.Approvers, *approver) ||
		!slices.Contains(operation.Operators, proposal.Body.Operator) ||
		!authorization.AllowsArguments(operation, proposal.Body.Arguments) ||
		!authorization.AllowsExecutable(operation, proposal.Body.Executable) || authorization.ValidateOperation(operation) != nil {
		return errors.New("proposal or approver denied by policy")
	}
	key, err := localfiles.SigningKey(*keyPath)
	if err != nil {
		return err
	}
	pub := key.Public().(ed25519.PublicKey)
	if !pub.Equal(policy.Approvers[*approver]) {
		return errors.New("approver key does not match policy")
	}
	if *approver == proposal.Body.Operator || pub.Equal(policy.Operators[proposal.Body.Operator]) {
		return errors.New("operators cannot decide their own proposals")
	}
	decision, err := (protocol.Decision{
		Version: protocol.Version, Proposal: digest, Approver: *approver, Choice: choice,
	}).Sign(key)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(decision)
}

func inspect(args []string) error {
	flags := flag.NewFlagSet("inspect", flag.ContinueOnError)
	policyPath := flags.String("policy", "", "endpoint policy snapshot for effective request details")
	authorityPath := flags.String("policy-authority-key", "", "trusted policy authority Ed25519 public key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return errors.New("usage: shellless inspect [-policy FILE] PROPOSAL")
	}
	proposal, digest, err := loadProposal(flags.Arg(0))
	if err != nil {
		return err
	}
	output := struct {
		Digest                 string                   `json:"digest"`
		Proposal               protocol.Proposal        `json:"proposal"`
		PolicyDigest           string                   `json:"policy_digest,omitempty"`
		EffectivePolicy        *authorization.Operation `json:"effective_policy,omitempty"`
		EffectiveExecutable    string                   `json:"effective_executable,omitempty"`
		UsesOverride           bool                     `json:"uses_argument_override,omitempty"`
		UsesExecutableOverride bool                     `json:"uses_executable_override,omitempty"`
	}{Digest: fmt.Sprintf("%x", digest), Proposal: proposal.Body}
	if *policyPath != "" || *authorityPath != "" {
		if *policyPath == "" || *authorityPath == "" {
			return errors.New("inspect policy details require both -policy and -policy-authority-key")
		}
		policy, err := localfiles.LoadSignedPolicy(*policyPath, *authorityPath)
		if err != nil {
			return err
		}
		policyDigest, err := policy.Digest()
		if err != nil {
			return err
		}
		if policyDigest != proposal.Body.Policy || policy.Realm != proposal.Body.Realm || policy.Target != proposal.Body.Target {
			return errors.New("policy does not match the signed proposal")
		}
		operation, ok := policy.Operations[proposal.Body.Operation]
		if !ok || !slices.Contains(operation.Operators, proposal.Body.Operator) ||
			!authorization.AllowsArguments(operation, proposal.Body.Arguments) ||
			!authorization.AllowsExecutable(operation, proposal.Body.Executable) || authorization.ValidateOperation(operation) != nil {
			return errors.New("proposal is outside the effective policy operation")
		}
		output.PolicyDigest, output.EffectivePolicy = policyDigest, &operation
		output.EffectiveExecutable = operation.Executable
		if proposal.Body.Executable != "" {
			output.EffectiveExecutable = proposal.Body.Executable
		}
		output.UsesOverride = !slices.Equal(operation.Arguments, proposal.Body.Arguments)
		output.UsesExecutableOverride = proposal.Body.Executable != "" && proposal.Body.Executable != operation.Executable
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(output)
}

func loadProposal(path string) (protocol.Signed[protocol.Proposal], [32]byte, error) {
	var proposal protocol.Signed[protocol.Proposal]
	if err := localfiles.LoadJSON(path, &proposal); err != nil {
		return proposal, [32]byte{}, err
	}
	digest, err := protocol.Digest(proposal)
	return proposal, digest, err
}
