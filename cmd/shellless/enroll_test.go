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

func TestKnownHostsAllowsStagedHostKeyRotation(t *testing.T) {
	oldSigner := newTestSSHSigner(t)
	newSigner := newTestSSHSigner(t)
	unknownSigner := newTestSSHSigner(t)
	address := "agent.example:2222"
	knownHostsFile := filepath.Join(t.TempDir(), "known_hosts")
	data := knownhosts.Line([]string{address}, oldSigner.PublicKey()) + "\n" +
		knownhosts.Line([]string{address}, newSigner.PublicKey()) + "\n"
	if err := os.WriteFile(knownHostsFile, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	callback, err := knownhosts.New(knownHostsFile)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]ssh.PublicKey{
		"old": oldSigner.PublicKey(), "new": newSigner.PublicKey(),
	} {
		if err := callback(address, &net.TCPAddr{}, key); err != nil {
			t.Errorf("staged %s host key rejected: %v", name, err)
		}
	}
	if err := callback(address, &net.TCPAddr{}, unknownSigner.PublicKey()); err == nil {
		t.Fatal("untrusted host key was accepted")
	}
}

func newTestSSHSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}
