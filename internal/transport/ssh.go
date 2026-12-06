package transport

import (
	"errors"
	"io"
	"net"
	"os"
	"time"

	"github.com/thomas-j-evans/shellless/internal/protocol"
	"golang.org/x/crypto/ssh"
)

const Subsystem = "shellless-v1"
const SubmitSubsystem = "shellless-submit-v1"
const AuditedSubmitSubsystem = "shellless-submit-v2"
const MonitorSubsystem = "shellless-monitor-v1"
const LookupSubsystem = "shellless-lookup-v1"
const AuditedLookupSubsystem = "shellless-lookup-v2"
const AuditedMonitorSubsystem = "shellless-monitor-v2"

// LoadSigner loads an OpenSSH private key. The key file is provisioned outside
// the application binary.
func LoadSigner(path string) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(data)
}

func ServerConfig(host ssh.Signer, authorized ssh.PublicKey) *ssh.ServerConfig {
	fingerprint := ssh.FingerprintSHA256(authorized)
	return ServerConfigWithKeyCheck(host, func(key ssh.PublicKey) bool {
		return ssh.FingerprintSHA256(key) == fingerprint
	})
}

// ServerConfigWithKeyCheck supports enrollment stores that can authorize
// multiple public keys and update them without replacing the SSH listener.
func ServerConfigWithKeyCheck(host ssh.Signer, check func(ssh.PublicKey) bool) *ssh.ServerConfig {
	config := &ssh.ServerConfig{
		MaxAuthTries: 3,
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "shellless" || check == nil || !check(key) {
				return nil, errors.New("SSH identity denied")
			}
			return nil, nil
		},
	}
	config.AddHostKey(host)
	return config
}

// ServeProbe authenticates one connection and serves one bounded v1 probe.
func ServeProbe(conn net.Conn, config *ssh.ServerConfig) error {
	return Serve(conn, config, nil, nil, nil)
}
func Serve(conn net.Conn, config *ssh.ServerConfig, submit, monitor, lookup func(io.ReadWriter) error, audited ...func(io.ReadWriter) error) error {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	server, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return err
	}
	defer server.Close()
	go ssh.DiscardRequests(requests)
	for incoming := range channels {
		if incoming.ChannelType() != "session" {
			_ = incoming.Reject(ssh.Prohibited, "only subsystem sessions are supported")
			continue
		}
		channel, requests, err := incoming.Accept()
		if err != nil {
			return err
		}
		defer channel.Close()
		// Reject additional channels while handling the first one.
		go func() {
			for incoming := range channels {
				_ = incoming.Reject(ssh.Prohibited, "one session per connection")
			}
		}()
		for request := range requests {
			var payload struct{ Name string }
			accepted := request.Type == "subsystem" &&
				ssh.Unmarshal(request.Payload, &payload) == nil &&
				(payload.Name == Subsystem || (submit != nil && payload.Name == SubmitSubsystem) ||
					(len(audited) > 0 && audited[0] != nil && payload.Name == AuditedSubmitSubsystem) ||
					(len(audited) > 1 && audited[1] != nil && payload.Name == AuditedLookupSubsystem) ||
					(len(audited) > 2 && audited[2] != nil && payload.Name == AuditedMonitorSubsystem) ||
					(monitor != nil && payload.Name == MonitorSubsystem) ||
					(lookup != nil && payload.Name == LookupSubsystem))
			if err := request.Reply(accepted, nil); err != nil {
				return err
			}
			if accepted {
				go ssh.DiscardRequests(requests)
				if payload.Name == MonitorSubsystem {
					if err := conn.SetDeadline(time.Now().Add(70 * time.Second)); err != nil {
						return err
					}
					return monitor(channel)
				}
				if payload.Name == AuditedMonitorSubsystem {
					if err := conn.SetDeadline(time.Now().Add(70 * time.Second)); err != nil {
						return err
					}
					return audited[2](channel)
				}
				if payload.Name == LookupSubsystem {
					return lookup(channel)
				}
				if payload.Name == SubmitSubsystem {
					return submit(channel)
				}
				if payload.Name == AuditedSubmitSubsystem {
					return audited[0](channel)
				}
				if payload.Name == AuditedLookupSubsystem {
					return audited[1](channel)
				}
				_, err = io.WriteString(channel, Subsystem+"\n")
				return err
			}
		}
		return io.ErrUnexpectedEOF
	}
	return io.ErrUnexpectedEOF
}

func Probe(conn net.Conn, config *ssh.ClientConfig, address string) error {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	transport, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		return err
	}
	client := ssh.NewClient(transport, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	output, err := session.StdoutPipe()
	if err != nil {
		return err
	}
	if err := session.RequestSubsystem(Subsystem); err != nil {
		return err
	}
	expected := Subsystem + "\n"
	reply, err := io.ReadAll(io.LimitReader(output, int64(len(expected)+1)))
	if err != nil {
		return err
	}
	if string(reply) != expected {
		return errors.New("unexpected subsystem response")
	}
	return nil
}

func Submit(conn net.Conn, config *ssh.ClientConfig, address string, submission protocol.Submission) (protocol.Response, error) {
	var response protocol.Response
	stream, err := OpenStream(conn, config, address, SubmitSubsystem)
	if err != nil {
		return response, err
	}
	defer stream.Close()
	if err := protocol.WriteFrame(stream, submission); err != nil {
		return response, err
	}
	err = protocol.ReadFrame(stream, &response)
	return response, err
}

func SubmitAudited(conn net.Conn, config *ssh.ClientConfig, address string, submission protocol.Submission) (protocol.AuditedResponse, error) {
	var response protocol.AuditedResponse
	stream, err := OpenStream(conn, config, address, AuditedSubmitSubsystem)
	if err != nil {
		return response, err
	}
	defer stream.Close()
	if err := protocol.WriteFrame(stream, submission); err != nil {
		return response, err
	}
	err = protocol.ReadFrame(stream, &response)
	return response, err
}

type Stream struct {
	ssh.Channel
	client *ssh.Client
}

func OpenStream(conn net.Conn, config *ssh.ClientConfig, address, subsystem string) (*Stream, error) {
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		conn.Close()
		return nil, err
	}
	transport, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		conn.Close()
		return nil, err
	}
	client := ssh.NewClient(transport, channels, requests)
	channel, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		client.Close()
		return nil, err
	}
	go ssh.DiscardRequests(requests)
	ok, err := channel.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{subsystem}))
	if err != nil || !ok {
		client.Close()
		if err == nil {
			err = errors.New("subsystem rejected")
		}
		return nil, err
	}
	if subsystem == MonitorSubsystem {
		if err := conn.SetDeadline(time.Now().Add(70 * time.Second)); err != nil {
			client.Close()
			return nil, err
		}
	}
	return &Stream{Channel: channel, client: client}, nil
}

func (s *Stream) Close() error {
	return s.client.Close()
}
