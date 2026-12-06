// Package protocol defines the signed artifacts exchanged by Shellless.
package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
)

const Version = 1

// sign encodes a typed v1 artifact as compact JSON in struct field order.
// Distinct signature domains keep artifacts from being used in other roles.
func sign[T artifact](key ed25519.PrivateKey, body T) (Signed[T], error) {
	if len(key) != ed25519.PrivateKeySize {
		return Signed[T]{}, errors.New("invalid Ed25519 private key")
	}
	message, err := signatureMessage(body)
	if err != nil {
		return Signed[T]{}, err
	}
	return Signed[T]{Body: body, Signature: ed25519.Sign(key, message)}, nil
}

func verify[T artifact](key ed25519.PublicKey, signed Signed[T]) error {
	if len(key) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 public key")
	}
	message, err := signatureMessage(signed.Body)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, message, signed.Signature) {
		return errors.New("invalid artifact signature")
	}
	return nil
}

func signatureMessage[T artifact](body T) ([]byte, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", body.kind(), err)
	}
	return append([]byte("shellless/v1/"+body.kind()+"\x00"), encoded...), nil
}

// Digest identifies the exact signed artifact, including its signature.
func Digest[T artifact](signed Signed[T]) ([32]byte, error) {
	body, err := signatureMessage(signed.Body)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append(body, signed.Signature...)), nil
}

type artifact interface {
	Proposal | Decision | Receipt | Lookup | AuditLink
	kind() string
}

type Signed[T artifact] struct {
	Body      T      `json:"body"`
	Signature []byte `json:"signature"`
}
