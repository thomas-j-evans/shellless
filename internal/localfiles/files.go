package localfiles

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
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
