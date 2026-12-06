package localfiles

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"github.com/thomas-j-evans/shellless/internal/authorization"
	"golang.org/x/crypto/ssh"
	"io"
	"os"
)

func LoadJSON(path string, destination any) error {
	const maxArtifactBytes = 64 << 10
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxArtifactBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxArtifactBytes {
		return errors.New("artifact exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("trailing data after artifact")
	}
	return nil
}

func SigningPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	public, _, options, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil || len(options) != 0 || len(rest) != 0 {
		return nil, errors.New("expected one unadorned Ed25519 public key")
	}
	cryptoKey, ok := public.(ssh.CryptoPublicKey)
	if !ok {
		return nil, errors.New("policy authority key must use Ed25519")
	}
	key, ok := cryptoKey.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("policy authority key must use Ed25519")
	}
	return key, nil
}

func LoadSignedPolicy(path, authorityPath string) (authorization.Policy, error) {
	policy, _, err := LoadSignedPolicyWithAuthority(path, authorityPath)
	return policy, err
}

func LoadSignedPolicyWithAuthority(path, authorityPath string) (authorization.Policy, ed25519.PublicKey, error) {
	var document authorization.SignedPolicy
	if err := LoadJSON(path, &document); err != nil {
		return authorization.Policy{}, nil, err
	}
	authority, err := SigningPublicKey(authorityPath)
	if err != nil {
		return authorization.Policy{}, nil, err
	}
	policy, err := document.Verify(authority)
	if err != nil {
		return authorization.Policy{}, nil, err
	}
	return policy, authority, nil
}

func SigningKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		return nil, err
	}
	switch value := key.(type) {
	case *ed25519.PrivateKey:
		return *value, nil
	case ed25519.PrivateKey:
		return value, nil
	default:
		return nil, errors.New("artifact signing requires an Ed25519 key")
	}
}
