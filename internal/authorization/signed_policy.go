package authorization

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

const SignedPolicyVersion = 1

// AuthorityID is the stable fingerprint persisted with endpoint policy state.
func AuthorityID(public ed25519.PublicKey) (string, error) {
	if len(public) != ed25519.PublicKeySize {
		return "", errors.New("invalid policy authority key")
	}
	digest := sha256.Sum256(public)
	return hex.EncodeToString(digest[:]), nil
}

// SignedPolicy keeps its authority signature outside Policy.Digest so the
// policy revision remains stable when the same body is re-signed.
type SignedPolicy struct {
	Version   int    `json:"version"`
	Policy    Policy `json:"policy"`
	Signature []byte `json:"signature"`
}

func SignPolicy(policy Policy, authority ed25519.PrivateKey) (SignedPolicy, error) {
	if len(authority) != ed25519.PrivateKeySize {
		return SignedPolicy{}, errors.New("invalid policy authority key")
	}
	digest, err := policy.Digest()
	if err != nil {
		return SignedPolicy{}, err
	}
	message := []byte("shellless/pre-v1/endpoint-policy\x00" + digest)
	return SignedPolicy{Version: SignedPolicyVersion, Policy: policy, Signature: ed25519.Sign(authority, message)}, nil
}

func (signed SignedPolicy) Verify(authority ed25519.PublicKey) (Policy, error) {
	if signed.Version != SignedPolicyVersion || len(authority) != ed25519.PublicKeySize ||
		len(signed.Signature) != ed25519.SignatureSize {
		return Policy{}, errors.New("invalid signed policy version or key")
	}
	digest, err := signed.Policy.Digest()
	if err != nil {
		return Policy{}, err
	}
	message := []byte("shellless/pre-v1/endpoint-policy\x00" + digest)
	if !ed25519.Verify(authority, message, signed.Signature) {
		return Policy{}, errors.New("endpoint policy signature is invalid")
	}
	return signed.Policy, nil
}
