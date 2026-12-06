package enrollment

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
)

func netPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	client, server := net.Pipe()
	return client, server
}

func TestNoisePairingAuthenticatesAndExchangesIdentity(t *testing.T) {
	invitation, err := NewInvitation("endpoint-1")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := invitation.String()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseInvitation(encoded)
	if err != nil || parsed != invitation {
		t.Fatalf("parsed invitation = %#v, error = %v", parsed, err)
	}

	makeSigner := func() ssh.Signer {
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
	host, client := makeSigner(), makeSigner()
	_, receiptPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientConn, serverConn := netPipe(t)
	defer clientConn.Close()
	defer serverConn.Close()

	committed := make(chan ssh.PublicKey, 1)
	serverErr := make(chan error, 1)
	go func() {
		consumed, err := Server(serverConn, invitation, host.PublicKey(), receiptPrivate.Public().(ed25519.PublicKey), func(key ssh.PublicKey) error {
			committed <- key
			return nil
		})
		_ = serverConn.Close()
		if err == nil && !consumed {
			err = errors.New("server completed without consuming invitation")
		}
		serverErr <- err
	}()
	identity, err := Client(clientConn, invitation, client.PublicKey())
	if err != nil {
		select {
		case serverError := <-serverErr:
			t.Fatalf("client error %v; server error %v", err, serverError)
		default:
			t.Fatal(err)
		}
	}
	if ssh.FingerprintSHA256(identity.HostKey) != ssh.FingerprintSHA256(host.PublicKey()) {
		t.Fatal("agent host key does not match")
	}
	if len(identity.ReceiptKey) != ed25519.PublicKeySize {
		t.Fatalf("receipt key length = %d", len(identity.ReceiptKey))
	}
	select {
	case key := <-committed:
		if ssh.FingerprintSHA256(key) != ssh.FingerprintSHA256(client.PublicKey()) {
			t.Fatal("committed client key does not match")
		}
	default:
		t.Fatal("client key was not committed")
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestParseInvitationRejectsNonCanonicalEncoding(t *testing.T) {
	invitation, err := NewInvitation("endpoint-1")
	if err != nil {
		t.Fatal(err)
	}
	token, err := invitation.String()
	if err != nil {
		t.Fatal(err)
	}
	for _, encoded := range []string{token + "\n", token + "\r\n"} {
		if _, err := ParseInvitation(encoded); err == nil {
			t.Fatalf("accepted non-canonical invitation encoding %q", encoded)
		}
	}
}

func TestLostEnrollmentResponseConsumesInvitationAndRequiresFreshInvite(t *testing.T) {
	invitation, err := NewInvitation("endpoint-1")
	if err != nil {
		t.Fatal(err)
	}
	host := newEnrollmentSigner(t)
	client := newEnrollmentSigner(t)
	_, receiptPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var consumed bool
	var committed ssh.PublicKey
	testCommit := func(key ssh.PublicKey) error {
		if consumed {
			return errors.New("enrollment invitation already consumed")
		}
		consumed = true
		committed = key
		return nil
	}

	clientConn, serverConn := net.Pipe()
	serverResult := make(chan struct {
		consumed bool
		err      error
	}, 1)
	go func() {
		used, err := Server(serverConn, invitation, host.PublicKey(), receiptPrivate.Public().(ed25519.PublicKey), testCommit)
		_ = serverConn.Close()
		serverResult <- struct {
			consumed bool
			err      error
		}{used, err}
	}()

	state, err := newHandshake(invitation, true)
	if err != nil {
		t.Fatal(err)
	}
	message, _, _, err := state.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(clientConn, message); err != nil {
		t.Fatal(err)
	}
	message, err = readFrame(clientConn)
	if err != nil {
		t.Fatal(err)
	}
	if payload, _, _, err := state.ReadMessage(nil, message); err != nil || len(payload) != 0 {
		t.Fatalf("invalid server handshake: payload=%q err=%v", payload, err)
	}
	message, sendCipher, _, err := state.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(clientConn, message); err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(enrollmentRequest{
		Version: version, EndpointID: invitation.EndpointID, ClientKey: client.PublicKey().Marshal(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := sendCipher.Encrypt(nil, nil, request)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(clientConn, ciphertext); err != nil {
		t.Fatal(err)
	}
	_ = clientConn.Close() // Simulate losing the authenticated response.
	result := <-serverResult
	if !result.consumed || result.err == nil {
		t.Fatalf("lost response result = consumed %v, error %v; want committed invitation and failed response", result.consumed, result.err)
	}
	if !consumed || committed == nil || ssh.FingerprintSHA256(committed) != ssh.FingerprintSHA256(client.PublicKey()) {
		t.Fatal("lost-response path did not retain the committed client identity")
	}

	retryClient, retryServer := net.Pipe()
	retryResult := make(chan struct {
		consumed bool
		err      error
	}, 1)
	go func() {
		used, err := Server(retryServer, invitation, host.PublicKey(), receiptPrivate.Public().(ed25519.PublicKey), testCommit)
		_ = retryServer.Close()
		retryResult <- struct {
			consumed bool
			err      error
		}{used, err}
	}()
	if _, err := Client(retryClient, invitation, client.PublicKey()); err == nil {
		t.Fatal("consumed invitation was accepted again after the response was lost")
	}
	_ = retryClient.Close()
	if result := <-retryResult; result.consumed || result.err != nil {
		t.Fatalf("replay result = consumed %v, error %v; want authenticated rejection", result.consumed, result.err)
	}
}

func TestNoisePairingRejectsWrongInvitation(t *testing.T) {
	serverInvitation, err := NewInvitation("endpoint-1")
	if err != nil {
		t.Fatal(err)
	}
	clientInvitation, err := NewInvitation("endpoint-1")
	if err != nil {
		t.Fatal(err)
	}
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	_, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ssh.NewSignerFromKey(clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	clientConn, serverConn := netPipe(t)
	defer clientConn.Close()
	defer serverConn.Close()
	serverErr := make(chan error, 1)
	go func() {
		consumed, err := Server(serverConn, serverInvitation, host.PublicKey(), make([]byte, ed25519.PublicKeySize), func(ssh.PublicKey) error {
			t.Error("commit must not run for a wrong invitation")
			return nil
		})
		_ = serverConn.Close()
		if consumed && err == nil {
			err = errors.New("wrong invitation was consumed")
		}
		serverErr <- err
	}()
	if _, err := Client(clientConn, clientInvitation, client.PublicKey()); err == nil {
		t.Fatal("pairing unexpectedly succeeded with the wrong invitation")
	}
	if err := <-serverErr; err == nil {
		t.Fatal("server unexpectedly accepted the wrong invitation")
	}
}

func TestInterruptedPairingDoesNotCommitClient(t *testing.T) {
	invitation, err := NewInvitation("endpoint-1")
	if err != nil {
		t.Fatal(err)
	}
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	commits := 0
	clientConn, serverConn := netPipe(t)
	serverErr := make(chan error, 1)
	go func() {
		_, err := Server(serverConn, invitation, host.PublicKey(), make([]byte, ed25519.PublicKeySize), func(ssh.PublicKey) error {
			commits++
			return nil
		})
		_ = serverConn.Close()
		serverErr <- err
	}()
	clientState, err := newHandshake(invitation, true)
	if err != nil {
		t.Fatal(err)
	}
	message, _, _, err := clientState.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(clientConn, message); err != nil {
		t.Fatal(err)
	}
	message, err = readFrame(clientConn)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := clientState.ReadMessage(nil, message); err != nil {
		t.Fatal(err)
	}
	_ = clientConn.Close()
	if err := <-serverErr; err == nil {
		t.Fatal("server accepted an interrupted pairing")
	}
	if commits != 0 {
		t.Fatal("interrupted pairing committed a client key")
	}

	clientSigner := newEnrollmentSigner(t)
	retryClient, retryServer := netPipe(t)
	retryDone := make(chan error, 1)
	go func() {
		consumed, err := Server(retryServer, invitation, host.PublicKey(), make([]byte, ed25519.PublicKeySize), func(ssh.PublicKey) error {
			commits++
			return nil
		})
		_ = retryServer.Close()
		if err == nil && !consumed {
			err = errors.New("retry did not consume the invitation")
		}
		retryDone <- err
	}()
	if _, err := Client(retryClient, invitation, clientSigner.PublicKey()); err != nil {
		t.Fatal(err)
	}
	_ = retryClient.Close()
	if err := <-retryDone; err != nil {
		t.Fatal(err)
	}
	if commits != 1 {
		t.Fatalf("valid retry committed %d times, want once", commits)
	}
}
