// Package enrollment implements the single-use bootstrap exchange for
// transport identity. It does not distribute or authorize endpoint policy.
package enrollment

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/flynn/noise"
	"golang.org/x/crypto/ssh"
)

const (
	version     = 1
	maxFrame    = 64 << 10
	handshakeID = "shellless/enrollment/noise-xxpsk3/v1"
)

// Invitation contains a 256-bit one-time secret and the endpoint identifier
// that is cryptographically bound into the Noise prologue.
type Invitation struct {
	EndpointID string   `json:"endpoint_id"`
	Secret     [32]byte `json:"secret"`
}

func NewInvitation(endpointID string) (Invitation, error) {
	var invitation Invitation
	if endpointID == "" || len(endpointID) > 128 {
		return invitation, errors.New("endpoint ID is required")
	}
	invitation.EndpointID = endpointID
	_, err := rand.Read(invitation.Secret[:])
	return invitation, err
}

// String encodes the invitation as one URL-safe, copyable token.
func (i Invitation) String() (string, error) {
	if i.EndpointID == "" || len(i.EndpointID) > 128 || i.Secret == ([32]byte{}) {
		return "", errors.New("invalid enrollment invitation")
	}
	data, err := json.Marshal(i)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func ParseInvitation(token string) (Invitation, error) {
	var invitation Invitation
	if token == "" || len(token) > 4096 {
		return invitation, errors.New("invalid enrollment invitation length")
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil {
		return invitation, errors.New("invalid enrollment invitation encoding")
	}
	if base64.RawURLEncoding.EncodeToString(data) != token {
		return invitation, errors.New("non-canonical enrollment invitation encoding")
	}
	if err := decodeCanonical(data, &invitation); err != nil {
		return invitation, errors.New("invalid enrollment invitation data")
	}
	if invitation.EndpointID == "" || len(invitation.EndpointID) > 128 || invitation.Secret == ([32]byte{}) {
		return Invitation{}, errors.New("invalid enrollment invitation")
	}
	return invitation, nil
}

// ID returns a stable identifier suitable for storing a hash of an invitation.
func (i Invitation) ID() string {
	sum := sha256.Sum256(i.Secret[:])
	return hex.EncodeToString(sum[:])
}

type Identity struct {
	EndpointID string
	HostKey    ssh.PublicKey
	ReceiptKey []byte
}

type enrollmentRequest struct {
	Version    int    `json:"version"`
	EndpointID string `json:"endpoint_id"`
	ClientKey  []byte `json:"client_key"`
}

type enrollmentResponse struct {
	Version    int    `json:"version"`
	EndpointID string `json:"endpoint_id"`
	HostKey    []byte `json:"host_key,omitempty"`
	ReceiptKey []byte `json:"receipt_key,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Client completes enrollment and returns the agent's authenticated public
// identity. The caller must store it without replacing conflicting trust.
func Client(conn net.Conn, invitation Invitation, clientKey ssh.PublicKey) (Identity, error) {
	if clientKey == nil {
		return Identity{}, errors.New("client SSH public key is required")
	}
	if err := setDeadline(conn); err != nil {
		return Identity{}, err
	}
	defer conn.SetDeadline(time.Time{})
	state, err := newHandshake(invitation, true)
	if err != nil {
		return Identity{}, err
	}
	message, _, _, err := state.WriteMessage(nil, nil)
	if err != nil || writeFrame(conn, message) != nil {
		return Identity{}, errors.New("could not start enrollment handshake")
	}
	message, err = readFrame(conn)
	if err != nil {
		return Identity{}, err
	}
	if payload, _, _, err := state.ReadMessage(nil, message); err != nil || len(payload) != 0 {
		return Identity{}, errors.New("invalid enrollment handshake response")
	}
	message, sendCipher, receiveCipher, err := state.WriteMessage(nil, nil)
	if err != nil {
		return Identity{}, errors.New("could not finish enrollment handshake")
	}
	if err := writeFrame(conn, message); err != nil {
		return Identity{}, err
	}
	request, err := json.Marshal(enrollmentRequest{Version: version, EndpointID: invitation.EndpointID, ClientKey: clientKey.Marshal()})
	if err != nil {
		return Identity{}, err
	}
	ciphertext, err := sendCipher.Encrypt(nil, nil, request)
	if err != nil || writeFrame(conn, ciphertext) != nil {
		return Identity{}, errors.New("could not send enrollment request")
	}
	ciphertext, err = readFrame(conn)
	if err != nil {
		return Identity{}, err
	}
	plaintext, err := receiveCipher.Decrypt(nil, nil, ciphertext)
	if err != nil {
		return Identity{}, errors.New("agent enrollment response failed authentication")
	}
	var response enrollmentResponse
	if err := decodeCanonical(plaintext, &response); err != nil || response.Version != version || response.EndpointID != invitation.EndpointID {
		return Identity{}, errors.New("invalid agent enrollment response")
	}
	if response.Error != "" {
		return Identity{}, fmt.Errorf("agent rejected enrollment: %s", response.Error)
	}
	if len(response.ReceiptKey) != 32 {
		return Identity{}, errors.New("agent returned an invalid receipt key")
	}
	hostKey, err := ssh.ParsePublicKey(response.HostKey)
	if err != nil {
		return Identity{}, errors.New("agent returned an invalid host key")
	}
	return Identity{EndpointID: response.EndpointID, HostKey: hostKey, ReceiptKey: response.ReceiptKey}, nil
}

// Server handles one invitation attempt. commit must atomically consume the
// invitation and persist the client key before returning nil.
func Server(conn net.Conn, invitation Invitation, hostKey ssh.PublicKey, receiptKey []byte,
	commit func(ssh.PublicKey) error) (bool, error) {
	if hostKey == nil || len(receiptKey) != 32 || commit == nil {
		return false, errors.New("invalid agent enrollment identity")
	}
	if err := setDeadline(conn); err != nil {
		return false, err
	}
	defer conn.SetDeadline(time.Time{})
	state, err := newHandshake(invitation, false)
	if err != nil {
		return false, err
	}
	message, err := readFrame(conn)
	if err != nil {
		return false, err
	}
	if payload, _, _, err := state.ReadMessage(nil, message); err != nil || len(payload) != 0 {
		return false, errors.New("invalid enrollment handshake request")
	}
	message, _, _, err = state.WriteMessage(nil, nil)
	if err != nil {
		return false, err
	}
	if err := writeFrame(conn, message); err != nil {
		return false, err
	}
	message, err = readFrame(conn)
	if err != nil {
		return false, err
	}
	payload, receiveCipher, sendCipher, err := state.ReadMessage(nil, message)
	if err != nil || len(payload) != 0 {
		return false, errors.New("enrollment invitation authentication failed")
	}
	return handleEnrollmentPayload(conn, invitation, hostKey, receiptKey, commit, sendCipher, receiveCipher)
}

func handleEnrollmentPayload(conn net.Conn, invitation Invitation, hostKey ssh.PublicKey, receiptKey []byte,
	commit func(ssh.PublicKey) error, sendCipher, receiveCipher *noise.CipherState) (bool, error) {
	ciphertext, err := readFrame(conn)
	if err != nil {
		return false, err
	}
	plaintext, err := receiveCipher.Decrypt(nil, nil, ciphertext)
	if err != nil {
		return false, errors.New("enrollment request failed authentication")
	}
	var request enrollmentRequest
	response := enrollmentResponse{Version: version, EndpointID: invitation.EndpointID}
	committed := false
	if err := decodeCanonical(plaintext, &request); err != nil || request.Version != version || request.EndpointID != invitation.EndpointID {
		response.Error = "invalid enrollment request"
	} else if key, err := ssh.ParsePublicKey(request.ClientKey); err != nil {
		response.Error = "invalid client public key"
	} else if err := commit(key); err != nil {
		response.Error = err.Error()
	} else {
		committed = true
		response.HostKey = hostKey.Marshal()
		response.ReceiptKey = append([]byte(nil), receiptKey...)
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		return committed, err
	}
	ciphertext, err = sendCipher.Encrypt(nil, nil, encoded)
	if err != nil {
		return committed, err
	}
	return committed, writeFrame(conn, ciphertext)
}

func newHandshake(invitation Invitation, initiator bool) (*noise.HandshakeState, error) {
	if invitation.EndpointID == "" || invitation.Secret == ([32]byte{}) {
		return nil, errors.New("invalid enrollment invitation")
	}
	cipherSuite := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
	static, err := cipherSuite.GenerateKeypair(rand.Reader)
	if err != nil {
		return nil, err
	}
	prologue := []byte(handshakeID + "/" + invitation.EndpointID + "/" + invitation.ID())
	return noise.NewHandshakeState(noise.Config{
		CipherSuite: cipherSuite, Pattern: noise.HandshakeXX, Initiator: initiator,
		Prologue: prologue, PresharedKey: invitation.Secret[:], PresharedKeyPlacement: 3,
		StaticKeypair: static,
	})
}

func setDeadline(conn net.Conn) error { return conn.SetDeadline(time.Now().Add(10 * time.Second)) }

func writeFrame(w io.Writer, data []byte) error {
	if len(data) == 0 || len(data) > maxFrame {
		return errors.New("invalid enrollment frame length")
	}
	var header [4]byte
	header[0] = byte(uint32(len(data)) >> 24)
	header[1] = byte(uint32(len(data)) >> 16)
	header[2] = byte(uint32(len(data)) >> 8)
	header[3] = byte(len(data))
	frame := append(header[:], data...)
	for len(frame) > 0 {
		n, err := w.Write(frame)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}

func readFrame(r io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := uint32(header[0])<<24 | uint32(header[1])<<16 | uint32(header[2])<<8 | uint32(header[3])
	if size == 0 || size > maxFrame {
		return nil, errors.New("invalid enrollment frame length")
	}
	data := make([]byte, size)
	_, err := io.ReadFull(r, data)
	return data, err
}

func decodeCanonical(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	canonical, err := json.Marshal(target)
	if err != nil {
		return err
	}
	if !bytes.Equal(data, canonical) {
		return errors.New("non-canonical enrollment data")
	}
	return nil
}
