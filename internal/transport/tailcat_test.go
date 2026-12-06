package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/thomas-j-evans/shellless/internal/enrollment"
	"golang.org/x/crypto/ssh"
)

func TestTailcatSSHProbe(t *testing.T) {
	previousLogWriter := log.Writer()
	var tailcatLogs bytes.Buffer
	log.SetOutput(&tailcatLogs)
	defer log.SetOutput(previousLogWriter)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	ports := []uint16{unusedTCPPort(t), unusedTCPPort(t)}
	if ports[0] == ports[1] {
		t.Fatal("test selected duplicate Tailcat ports")
	}
	listeners, address, err := ListenTailcatPorts(ctx, ports...)
	if err != nil {
		t.Fatal(err)
	}
	defer listeners[0].Close()
	defer listeners[1].Close()
	sshListener, enrollmentListener := listeners[0], listeners[1]

	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	_, receiptPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	invitation, err := enrollment.NewInvitation("tailcat-endpoint")
	if err != nil {
		t.Fatal(err)
	}

	var enrolledKey []byte
	enrollmentDone := make(chan error, 1)
	go func() {
		conn, err := enrollmentListener.Accept()
		if err != nil {
			enrollmentDone <- err
			return
		}
		defer conn.Close()
		consumed, err := enrollment.Server(conn, invitation, hostSigner.PublicKey(), receiptPrivate.Public().(ed25519.PublicKey), func(key ssh.PublicKey) error {
			enrolledKey = key.Marshal()
			return nil
		})
		if err == nil && !consumed {
			err = errors.New("Tailcat pairing did not consume the invitation")
		}
		enrollmentDone <- err
	}()

	enrollmentConn, err := DialTailcat(ctx, address, ports[1])
	if err != nil {
		t.Fatal(err)
	}
	identity, err := enrollment.Client(enrollmentConn, invitation, clientSigner.PublicKey())
	_ = enrollmentConn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := <-enrollmentDone; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enrolledKey, clientSigner.PublicKey().Marshal()) {
		t.Fatal("Tailcat enrollment did not store the client key")
	}

	accepted := make(chan error, 1)
	go func() {
		conn, err := sshListener.Accept()
		if err != nil {
			accepted <- err
			return
		}
		key, err := ssh.ParsePublicKey(enrolledKey)
		if err != nil {
			accepted <- err
			return
		}
		accepted <- ServeProbe(conn, ServerConfig(hostSigner, key))
	}()

	conn, err := DialTailcat(ctx, address, ports[0])
	if err != nil {
		t.Fatal(err)
	}
	clientConfig := &ssh.ClientConfig{
		User:            "shellless",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientSigner)},
		HostKeyCallback: ssh.FixedHostKey(identity.HostKey),
		Timeout:         20 * time.Second,
	}
	if err := Probe(conn, clientConfig, "127.0.0.1:"+strconv.Itoa(int(ports[0]))); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if tailcatLogs.Len() != 0 {
		t.Fatalf("Tailcat transport emitted %d bytes of verbose networking logs", tailcatLogs.Len())
	}
}

func unusedTCPPort(t *testing.T) uint16 {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}
