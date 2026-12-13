package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/thomas-j-evans/shellless/internal/localfiles"
	"github.com/thomas-j-evans/shellless/internal/transport"
	"golang.org/x/crypto/ssh"
)

func TestInitializeKeysCreatesPrivateIdentityOnce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent-identity")
	if err := initializeKeys(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"host-key", "receipt-key"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
	}
	if _, err := transport.LoadSigner(filepath.Join(dir, "host-key")); err != nil {
		t.Fatalf("generated host key is invalid: %v", err)
	}
	receipt, err := localfiles.SigningKey(filepath.Join(dir, "receipt-key"))
	if err != nil || len(receipt) != ed25519.PrivateKeySize {
		t.Fatalf("generated receipt key is invalid: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "host-key.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, options, rest, err := ssh.ParseAuthorizedKey(data); err != nil || len(options) != 0 || len(rest) != 0 {
		t.Fatalf("generated host public key is invalid: %v", err)
	}
	if err := initializeKeys(dir); err == nil {
		t.Fatal("existing identity directory was replaced")
	}
}

func TestLoadStaticClientKeyAllowsMissingFileWithEnrollmentState(t *testing.T) {
	key, err := loadStaticClientKey(filepath.Join(t.TempDir(), "missing.pub"), true)
	if err != nil {
		t.Fatalf("missing optional static key with enrollment state: %v", err)
	}
	if key != nil {
		t.Fatal("missing static key unexpectedly loaded")
	}
}

func TestLoadStaticClientKeyRejectsMissingFileWithoutEnrollmentState(t *testing.T) {
	if _, err := loadStaticClientKey(filepath.Join(t.TempDir(), "missing.pub"), false); err == nil {
		t.Fatal("missing static client key accepted without enrollment state")
	}
}
