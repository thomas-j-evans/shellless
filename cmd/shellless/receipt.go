package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"

	"github.com/thomas-j-evans/shellless/internal/localfiles"
	"github.com/thomas-j-evans/shellless/internal/protocol"
	"github.com/thomas-j-evans/shellless/internal/transport"
)

func receipt(args []string) error {
	flags := flag.NewFlagSet("receipt", flag.ContinueOnError)
	options := registerConnection(flags)
	receiptPath := flags.String("receipt-key", "", "trusted agent public receipt key")
	operatorPath := flags.String("key", "", "operator Ed25519 private key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if options.identity == "" || options.hosts == "" || *receiptPath == "" || *operatorPath == "" || flags.NArg() != 1 {
		return errors.New("usage: shellless receipt -identity KEY -known-hosts FILE -receipt-key PUBLIC_KEY -key OPERATOR_KEY PROPOSAL")
	}
	proposal, digest, err := loadProposal(flags.Arg(0))
	if err != nil {
		return err
	}
	receiptKey, err := loadReceiptKey(*receiptPath)
	if err != nil {
		return err
	}
	operator, err := localfiles.SigningKey(*operatorPath)
	if err != nil {
		return err
	}
	conn, config, err := options.connect()
	if err != nil {
		return err
	}
	stream, err := transport.OpenStream(conn, config, options.address, transport.AuditedLookupSubsystem)
	if err != nil {
		return err
	}
	defer stream.Close()
	var challenge protocol.LookupChallenge
	if err := protocol.ReadFrame(stream, &challenge); err != nil {
		return err
	}
	if raw, err := hex.DecodeString(challenge.Nonce); err != nil || len(raw) != 16 {
		return errors.New("invalid receipt lookup challenge")
	}
	proof, err := (protocol.Lookup{Version: protocol.Version, Challenge: challenge.Nonce, Proposal: digest}).Sign(operator)
	if err != nil {
		return err
	}
	if err := protocol.WriteFrame(stream, protocol.LookupRequest{Proposal: proposal, Proof: proof}); err != nil {
		return err
	}
	var audited protocol.AuditedResponse
	if err := protocol.ReadFrame(stream, &audited); err != nil {
		return err
	}
	if audited.Response.Error != "" {
		return errors.New(audited.Response.Error)
	}
	if audited.Response.Result == nil || audited.AuditLink == nil {
		return errors.New("missing stored receipt or audit link")
	}
	result := audited.Response.Result
	if err := verifyProposalReceipt(result.Receipt, receiptKey, proposal.Body, digest); err != nil {
		return err
	}
	if err := verifyAuditLink(*audited.AuditLink, result.Receipt, receiptKey); err != nil {
		return err
	}
	if proposal.Body.Operation == "htop" {
		if len(result.Stdout) > 0 || len(result.Stderr) > 0 {
			return errors.New("unexpected output in stored monitor receipt")
		}
		return json.NewEncoder(os.Stdout).Encode(audited)
	}
	if result.Receipt.Body.Stdout != sha256.Sum256(result.Stdout) ||
		result.Receipt.Body.Stderr != sha256.Sum256(result.Stderr) {
		return errors.New("receipt does not match stored output")
	}
	return json.NewEncoder(os.Stdout).Encode(audited)
}
