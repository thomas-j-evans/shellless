package enrollment

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thomas-j-evans/shellless/internal/agent"
	"github.com/thomas-j-evans/shellless/internal/transport"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestPairingEnablesAuthenticatedSSH(t *testing.T) {
	state, err := agent.OpenState(filepath.Join(t.TempDir(), "state.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()

	invitation, err := NewInvitation("endpoint-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := state.CreateInvitation(invitation.ID(), invitation.EndpointID, time.Now().Add(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	hostSigner := newEnrollmentSigner(t)
	clientSigner := newEnrollmentSigner(t)
	_, receiptPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enrollmentListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer enrollmentListener.Close()
	enrollmentDone := make(chan error, 1)
	go func() {
		conn, err := enrollmentListener.Accept()
		if err != nil {
			enrollmentDone <- err
			return
		}
		defer conn.Close()
		consumed, err := Server(conn, invitation, hostSigner.PublicKey(), receiptPrivate.Public().(ed25519.PublicKey), func(key ssh.PublicKey) error {
			return state.ConsumeInvitation(invitation.ID(), invitation.EndpointID, key.Marshal(), time.Now())
		})
		if err == nil && !consumed {
			enrollmentDone <- errors.New("pairing did not consume the invitation")
			return
		}
		enrollmentDone <- err
	}()
	clientConn, err := net.DialTimeout("tcp", enrollmentListener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := Client(clientConn, invitation, clientSigner.PublicKey())
	clientConn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := <-enrollmentDone; err != nil {
		t.Fatal(err)
	}
	if ssh.FingerprintSHA256(identity.HostKey) != ssh.FingerprintSHA256(hostSigner.PublicKey()) {
		t.Fatal("paired host identity does not match")
	}
	if found, err := state.HasEnrolledClient(clientSigner.PublicKey().Marshal()); err != nil || !found {
		t.Fatalf("paired client key not in enrollment store: found=%v err=%v", found, err)
	}
	logicalAddress := "endpoint-1:2222"
	knownHostsPath := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(knownHostsPath, []byte(knownhosts.Line([]string{logicalAddress}, identity.HostKey)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	knownHostCallback := func() ssh.HostKeyCallback {
		t.Helper()
		callback, err := knownhosts.New(knownHostsPath)
		if err != nil {
			t.Fatal(err)
		}
		return callback
	}

	sshListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshListener.Close()
	sshDone := make(chan error, 1)
	go func() {
		conn, err := sshListener.Accept()
		if err != nil {
			sshDone <- err
			return
		}
		sshDone <- transport.ServeProbe(conn, transport.ServerConfigWithKeyCheck(hostSigner, func(key ssh.PublicKey) bool {
			found, err := state.HasEnrolledClient(key.Marshal())
			return err == nil && found
		}))
	}()
	sshConn, err := net.DialTimeout("tcp", sshListener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ClientConfig{
		User: "shellless", Auth: []ssh.AuthMethod{ssh.PublicKeys(clientSigner)},
		HostKeyCallback: knownHostCallback(), Timeout: time.Second,
	}
	if err := transport.Probe(sshConn, config, logicalAddress); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-sshDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SSH probe did not finish")
	}

	rotatedHostSigner := newEnrollmentSigner(t)
	knownHosts, err := os.ReadFile(knownHostsPath)
	if err != nil {
		t.Fatal(err)
	}
	knownHosts = append(knownHosts, []byte(knownhosts.Line([]string{logicalAddress}, rotatedHostSigner.PublicKey())+"\n")...)
	if err := os.WriteFile(knownHostsPath, knownHosts, 0600); err != nil {
		t.Fatal(err)
	}
	rotatedListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rotatedListener.Close()
	rotatedDone := make(chan error, 1)
	go func() {
		conn, err := rotatedListener.Accept()
		if err != nil {
			rotatedDone <- err
			return
		}
		rotatedDone <- transport.ServeProbe(conn, transport.ServerConfigWithKeyCheck(rotatedHostSigner, func(key ssh.PublicKey) bool {
			found, err := state.HasEnrolledClient(key.Marshal())
			return err == nil && found
		}))
	}()
	rotatedConn, err := net.DialTimeout("tcp", rotatedListener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rotatedConfig := &ssh.ClientConfig{
		User: "shellless", Auth: []ssh.AuthMethod{ssh.PublicKeys(clientSigner)},
		HostKeyCallback: knownHostCallback(), Timeout: time.Second,
	}
	if err := transport.Probe(rotatedConn, rotatedConfig, logicalAddress); err != nil {
		t.Fatalf("staged known_hosts overlap rejected the rotated host key: %v", err)
	}
	if err := <-rotatedDone; err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(knownHostsPath, []byte(knownhosts.Line([]string{logicalAddress}, rotatedHostSigner.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	retiredCallback := knownHostCallback()
	if err := retiredCallback(logicalAddress, &net.TCPAddr{}, hostSigner.PublicKey()); err == nil {
		t.Fatal("retired host key remained trusted after overlap cleanup")
	}
	if err := retiredCallback(logicalAddress, &net.TCPAddr{}, rotatedHostSigner.PublicKey()); err != nil {
		t.Fatalf("rotated host key was not trusted after cleanup: %v", err)
	}
}

func newEnrollmentSigner(t *testing.T) ssh.Signer {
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
