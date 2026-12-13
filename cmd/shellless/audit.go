package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/thomas-j-evans/shellless/internal/protocol"
)

func auditCheckpoint(args []string) error {
	flags := flag.NewFlagSet("audit-checkpoint", flag.ContinueOnError)
	receiptPath := flags.String("receipt-key", "", "trusted agent receipt public key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *receiptPath == "" || flags.NArg() != 1 {
		return errors.New("usage: shellless audit-checkpoint -receipt-key PUBLIC_KEY AUDITED_RESULT")
	}
	key, err := loadReceiptKey(*receiptPath)
	if err != nil {
		return err
	}
	data, err := readAuditFile(flags.Arg(0), 64<<20)
	if err != nil {
		return err
	}
	var audited protocol.AuditedResponse
	if err := decodeAudit(data, &audited); err != nil || audited.Response.Result == nil || audited.AuditLink == nil {
		return errors.New("file must contain an audited submission response")
	}
	if err := verifyAuditLink(*audited.AuditLink, audited.Response.Result.Receipt, key); err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(audited.AuditLink)
}

func auditVerify(args []string) error {
	flags := flag.NewFlagSet("audit-verify", flag.ContinueOnError)
	receiptPath := flags.String("receipt-key", "", "trusted agent receipt public key")
	var rotations []string
	flags.Func("receipt-key-from", "FIRST_SEQUENCE=PUBLIC_KEY_FILE for a trusted receipt-key rotation (repeatable)", func(value string) error {
		rotations = append(rotations, value)
		return nil
	})
	checkpointPath := flags.String("checkpoint", "", "independently retained signed audit-link checkpoint")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *receiptPath == "" || flags.NArg() != 1 {
		return errors.New("usage: shellless audit-verify -receipt-key INITIAL_PUBLIC_KEY [-receipt-key-from FIRST_SEQUENCE=PUBLIC_KEY_FILE ...] [-checkpoint LINK] AUDIT_BUNDLE")
	}
	keys, err := loadAuditKeySchedule(*receiptPath, rotations)
	if err != nil {
		return err
	}
	var checkpoint *protocol.Signed[protocol.AuditLink]
	if *checkpointPath != "" {
		var anchor protocol.Signed[protocol.AuditLink]
		if err := loadAuditJSON(*checkpointPath, &anchor, 64<<10); err != nil {
			return err
		}
		if err := validateAuditLinkWithKeys(anchor, keys); err != nil {
			return fmt.Errorf("checkpoint: %w", err)
		}
		checkpoint = &anchor
	}
	bundle, err := loadAuditBundle(flags.Arg(0))
	if err != nil {
		return err
	}
	verified, sequence, err := verifyAuditBundleWithKeys(bundle, checkpoint, keys)
	if err != nil {
		return err
	}
	fmt.Printf("verified %d chained receipts through sequence %d\n", verified, sequence)
	return nil
}

func verifyAuditLink(link protocol.Signed[protocol.AuditLink], receipt protocol.Signed[protocol.Receipt], key ed25519.PublicKey) error {
	return verifyAuditLinkWithKeys(link, receipt, singleAuditKey(key))
}

func verifyAuditLinkWithKeys(link protocol.Signed[protocol.AuditLink], receipt protocol.Signed[protocol.Receipt], keys auditKeySchedule) error {
	key, ok := keys.keyFor(link.Body.Sequence)
	if !ok {
		return errors.New("no trusted receipt key is configured for this audit sequence")
	}
	if err := receipt.Verify(key); err != nil {
		return fmt.Errorf("receipt: %w", err)
	}
	if err := validateAuditLinkWithKeys(link, keys); err != nil {
		return err
	}
	digest, err := protocol.Digest(receipt)
	if err != nil {
		return err
	}
	if link.Body.Receipt != digest || link.Body.Realm != receipt.Body.Realm || link.Body.Target != receipt.Body.Target {
		return errors.New("audit link does not bind this receipt and endpoint")
	}
	return nil
}

func validateAuditLink(link protocol.Signed[protocol.AuditLink], key ed25519.PublicKey) error {
	return validateAuditLinkWithKeys(link, singleAuditKey(key))
}

func validateAuditLinkWithKeys(link protocol.Signed[protocol.AuditLink], keys auditKeySchedule) error {
	key, ok := keys.keyFor(link.Body.Sequence)
	if !ok {
		return errors.New("no trusted receipt key is configured for this audit sequence")
	}
	if err := link.Verify(key); err != nil {
		return err
	}
	body := link.Body
	if body.Version != 2 || body.Sequence == 0 || body.Realm == "" || body.Target == "" ||
		(body.Sequence == 1 && len(body.Previous) != 0) || (body.Sequence > 1 && len(body.Previous) != 32) {
		return errors.New("audit link has an invalid version, sequence or previous link")
	}
	return nil
}

func verifyAuditBundle(bundle protocol.AuditBundle, checkpoint *protocol.Signed[protocol.AuditLink], key ed25519.PublicKey) (int, uint64, error) {
	return verifyAuditBundleWithKeys(bundle, checkpoint, singleAuditKey(key))
}

func verifyAuditBundleWithKeys(bundle protocol.AuditBundle, checkpoint *protocol.Signed[protocol.AuditLink], keys auditKeySchedule) (int, uint64, error) {
	if bundle.Version != protocol.AuditBundleVersion || len(bundle.Entries) == 0 || bundle.Checkpoint == nil {
		return 0, 0, errors.New("audit bundle is empty, unsupported or missing its checkpoint")
	}
	links := make([][32]byte, len(bundle.Entries))
	var realm, target string
	for i, entry := range bundle.Entries {
		if err := verifyAuditLinkWithKeys(entry.Link, entry.Receipt, keys); err != nil {
			return 0, 0, fmt.Errorf("audit entry %d: %w", i, err)
		}
		if i == 0 {
			realm, target = entry.Link.Body.Realm, entry.Link.Body.Target
		} else if entry.Link.Body.Realm != realm || entry.Link.Body.Target != target {
			return 0, 0, errors.New("audit bundle crosses endpoint identities")
		}
		links[i], _ = protocol.Digest(entry.Link)
		if i > 0 {
			prior := bundle.Entries[i-1].Link.Body
			current := entry.Link.Body
			if current.Sequence != prior.Sequence+1 || !bytes.Equal(current.Previous, links[i-1][:]) {
				return 0, 0, errors.New("audit bundle contains a sequence gap or broken hash link")
			}
		}
	}
	last := bundle.Entries[len(bundle.Entries)-1].Link
	if err := validateAuditLinkWithKeys(*bundle.Checkpoint, keys); err != nil {
		return 0, 0, fmt.Errorf("bundle checkpoint: %w", err)
	}
	checkpointDigest, err := protocol.Digest(*bundle.Checkpoint)
	if err != nil {
		return 0, 0, err
	}
	if checkpointDigest != links[len(links)-1] || bundle.Checkpoint.Body.Sequence != last.Body.Sequence {
		return 0, 0, errors.New("bundle checkpoint does not match its final audit link")
	}

	start := 0
	var priorSequence uint64
	var priorDigest [32]byte
	if checkpoint != nil {
		if checkpoint.Body.Realm != realm || checkpoint.Body.Target != target {
			return 0, 0, errors.New("retained checkpoint belongs to another endpoint")
		}
		if err := validateAuditLinkWithKeys(*checkpoint, keys); err != nil {
			return 0, 0, fmt.Errorf("retained checkpoint: %w", err)
		}
		priorSequence = checkpoint.Body.Sequence
		priorDigest, err = protocol.Digest(*checkpoint)
		if err != nil {
			return 0, 0, err
		}
		foundAt := -1
		for i, entry := range bundle.Entries {
			body := entry.Link.Body
			if body.Realm != checkpoint.Body.Realm || body.Target != checkpoint.Body.Target {
				return 0, 0, errors.New("audit bundle crosses endpoint identities")
			}
			if body.Sequence == priorSequence {
				if links[i] != priorDigest {
					return 0, 0, errors.New("audit bundle conflicts with retained checkpoint")
				}
				foundAt = i
				break
			}
		}
		if foundAt >= 0 {
			start = foundAt + 1
		} else {
			if bundle.Entries[0].Link.Body.Sequence != priorSequence+1 {
				return 0, 0, errors.New("audit bundle omits the retained checkpoint or starts after a gap")
			}
		}
	} else {
		if bundle.Entries[0].Link.Body.Sequence != 1 || len(bundle.Entries[0].Link.Body.Previous) != 0 {
			return 0, 0, errors.New("full audit bundle must begin at sequence 1")
		}
		priorSequence = 0
	}
	for i := start; i < len(bundle.Entries); i++ {
		link := bundle.Entries[i].Link.Body
		if link.Sequence != priorSequence+1 ||
			(priorSequence == 0 && len(link.Previous) != 0) ||
			(priorSequence > 0 && !bytes.Equal(link.Previous, priorDigest[:])) {
			return 0, 0, errors.New("audit chain does not extend from the retained checkpoint")
		}
		priorDigest = links[i]
		priorSequence = link.Sequence
	}
	if checkpoint != nil && (last.Body.Realm != checkpoint.Body.Realm || last.Body.Target != checkpoint.Body.Target) {
		return 0, 0, errors.New("bundle checkpoint belongs to another endpoint")
	}
	return len(bundle.Entries) - start, last.Body.Sequence, nil
}

func loadAuditBundle(path string) (protocol.AuditBundle, error) {
	var bundle protocol.AuditBundle
	err := loadAuditJSON(path, &bundle, 64<<20)
	return bundle, err
}

func loadAuditJSON(path string, target any, limit int64) error {
	data, err := readAuditFile(path, limit)
	if err != nil {
		return err
	}
	return decodeAudit(data, target)
}

func decodeAudit(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("trailing data after audit artifact")
	}
	return nil
}

func readAuditFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("audit artifact exceeds size limit")
	}
	return data, nil
}

type auditKeyTransition struct {
	first uint64
	key   ed25519.PublicKey
}

type auditKeySchedule struct {
	initial     ed25519.PublicKey
	transitions []auditKeyTransition
}

func singleAuditKey(key ed25519.PublicKey) auditKeySchedule {
	return auditKeySchedule{initial: key}
}

func (s auditKeySchedule) keyFor(sequence uint64) (ed25519.PublicKey, bool) {
	if len(s.initial) != ed25519.PublicKeySize || sequence == 0 {
		return nil, false
	}
	key := s.initial
	for _, transition := range s.transitions {
		if sequence < transition.first {
			break
		}
		key = transition.key
	}
	return key, true
}

func loadAuditKeySchedule(initialPath string, rotations []string) (auditKeySchedule, error) {
	initial, err := loadReceiptKey(initialPath)
	if err != nil {
		return auditKeySchedule{}, err
	}
	schedule := singleAuditKey(initial)
	seen := map[uint64]bool{}
	for _, rotation := range rotations {
		sequenceText, keyPath, ok := strings.Cut(rotation, "=")
		if !ok || sequenceText == "" || keyPath == "" {
			return auditKeySchedule{}, fmt.Errorf("invalid receipt-key-from %q: expected FIRST_SEQUENCE=PUBLIC_KEY_FILE", rotation)
		}
		sequence, err := strconv.ParseUint(sequenceText, 10, 64)
		if err != nil || sequence < 2 {
			return auditKeySchedule{}, fmt.Errorf("invalid receipt-key-from sequence %q: must be at least 2", sequenceText)
		}
		if seen[sequence] {
			return auditKeySchedule{}, fmt.Errorf("duplicate receipt-key-from sequence %d", sequence)
		}
		seen[sequence] = true
		key, err := loadReceiptKey(keyPath)
		if err != nil {
			return auditKeySchedule{}, fmt.Errorf("receipt key from sequence %d: %w", sequence, err)
		}
		schedule.transitions = append(schedule.transitions, auditKeyTransition{first: sequence, key: key})
	}
	sort.Slice(schedule.transitions, func(i, j int) bool {
		return schedule.transitions[i].first < schedule.transitions[j].first
	})
	return schedule, nil
}
