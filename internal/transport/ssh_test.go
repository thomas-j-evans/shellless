package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestProbeEnforcesBothSSHIdentities(t *testing.T) {
	newSigner := func() ssh.Signer {
		t.Helper()
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	host, client, unknown := newSigner(), newSigner(), newSigner()
	for _, tt := range []struct {
		name    string
		client  ssh.Signer
		trusted ssh.PublicKey
		accept  bool
	}{
		{"enrolled", client, host.PublicKey(), true},
		{"unknown client", unknown, host.PublicKey(), false},
		{"unknown host", client, unknown.PublicKey(), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			address := listener.Addr().String()
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				done <- ServeProbe(conn, ServerConfig(host, client.PublicKey()))
			}()
			conn, err := net.Dial("tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			err = Probe(conn, &ssh.ClientConfig{
				User: "shellless", Auth: []ssh.AuthMethod{ssh.PublicKeys(tt.client)},
				HostKeyCallback: ssh.FixedHostKey(tt.trusted),
			}, address)
			serverErr := <-done
			if (err == nil) != tt.accept || (serverErr == nil) != tt.accept {
				t.Fatalf("client error %v, server error %v, expected success %v", err, serverErr, tt.accept)
			}
		})
	}
}
