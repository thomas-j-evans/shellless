package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"slices"

	"github.com/thomas-j-evans/shellless/internal/localfiles"
	"github.com/thomas-j-evans/shellless/internal/protocol"
	"github.com/thomas-j-evans/shellless/internal/transport"
	"golang.org/x/crypto/ssh"
)

func submit(args []string) error {
	flags := flag.NewFlagSet("submit", flag.ContinueOnError)
	options := registerConnection(flags)
	receiptPath := flags.String("receipt-key", "", "trusted agent SSH-format Ed25519 receipt public key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if options.identity == "" || options.hosts == "" || *receiptPath == "" || flags.NArg() < 2 || flags.NArg() > 17 {
		return errors.New("usage: shellless submit -identity KEY -known-hosts FILE -receipt-key PUBLIC_KEY PROPOSAL DECISION...")
	}
	in, err := readSubmission(flags.Args())
	if err != nil {
		return err
	}
	receiptKey, err := loadReceiptKey(*receiptPath)
	if err != nil {
		return err
	}
	conn, config, err := options.connect()
	if err != nil {
		return err
	}
	audited, err := transport.SubmitAudited(conn, config, options.address, in.request)
	if err != nil {
		return err
	}
	response := audited.Response
	if response.Error != "" {
		return errors.New(response.Error)
	}
	if response.Result == nil {
		return errors.New("missing execution result")
	}
	result := response.Result
	if err := in.verifyReceipt(result.Receipt, receiptKey); err != nil {
		return err
	}
	if audited.AuditLink == nil {
		return errors.New("agent did not provide a signed audit link")
	}
	if err := verifyAuditLink(*audited.AuditLink, result.Receipt, receiptKey); err != nil {
		return err
	}
	if result.Receipt.Body.Stdout != sha256.Sum256(result.Stdout) ||
		result.Receipt.Body.Stderr != sha256.Sum256(result.Stderr) {
		return errors.New("receipt does not match output")
	}
	return json.NewEncoder(os.Stdout).Encode(audited)
}

type inputs struct {
	request   protocol.Submission
	proposal  [32]byte
	decisions [][32]byte
}

func readSubmission(files []string) (inputs, error) {
	proposal, digest, err := loadProposal(files[0])
	if err != nil {
		return inputs{}, err
	}
	request := protocol.Submission{Proposal: proposal}
	var decisions [][32]byte
	for _, name := range files[1:] {
		var decision protocol.Signed[protocol.Decision]
		if err := localfiles.LoadJSON(name, &decision); err != nil {
			return inputs{}, err
		}
		decisionDigest, err := protocol.Digest(decision)
		if err != nil {
			return inputs{}, err
		}
		decisions = append(decisions, decisionDigest)
		request.Decisions = append(request.Decisions, decision)
	}
	return inputs{request: request, proposal: digest, decisions: decisions}, nil
}

func loadReceiptKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	public, _, keyOptions, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil || len(keyOptions) != 0 || len(rest) != 0 {
		return nil, errors.New("expected an unadorned receipt public key")
	}
	cryptoKey, ok := public.(ssh.CryptoPublicKey)
	if !ok {
		return nil, errors.New("invalid receipt public key")
	}
	receiptKey, ok := cryptoKey.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("receipt key must use Ed25519")
	}
	return receiptKey, nil
}

func (in inputs) verifyReceipt(signed protocol.Signed[protocol.Receipt], key ed25519.PublicKey) error {
	if err := verifyProposalReceipt(signed, key, in.request.Proposal.Body, in.proposal); err != nil {
		return err
	}
	if !slices.Equal(signed.Body.Decisions, in.decisions) {
		return errors.New("receipt does not match submitted decisions")
	}
	return nil
}

func verifyProposalReceipt(signed protocol.Signed[protocol.Receipt], key ed25519.PublicKey, proposal protocol.Proposal, digest [32]byte) error {
	if err := signed.Verify(key); err != nil {
		return err
	}
	receipt := signed.Body
	if receipt.Version != protocol.Version || receipt.Realm != proposal.Realm ||
		receipt.Target != proposal.Target || receipt.Proposal != digest {
		return errors.New("receipt does not match proposal")
	}
	return nil
}
