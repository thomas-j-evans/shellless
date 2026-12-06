package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/thomas-j-evans/shellless/internal/enrollment"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestWriteEnrollmentBundleIsRestrictiveAndDoesNotReplace(t *testing.T) {
	_, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, receiptPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	identity := enrollment.Identity{
		EndpointID: "endpoint-1", HostKey: hostSigner.PublicKey(),
		ReceiptKey: receiptPrivate.Public().(ed25519.PublicKey),
	}
	output := filepath.Join(t.TempDir(), "enrollment")
	if err := writeEnrollmentBundle(output, "127.0.0.1:2222", clientPrivate, identity); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(output, "client-key"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("client key mode = %o, want 600", info.Mode().Perm())
	}
	callback, err := knownhosts.New(filepath.Join(output, "known_hosts"))
	if err != nil {
		t.Fatal(err)
	}
	if err := callback("127.0.0.1:2222", &net.TCPAddr{}, identity.HostKey); err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentBundle(output, "127.0.0.1:2222", clientPrivate, identity); err == nil {
		t.Fatal("existing enrollment bundle was replaced")
	}
}
