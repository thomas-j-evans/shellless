package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/thomas-j-evans/shellless/internal/enrollment"
	"github.com/thomas-j-evans/shellless/internal/transport"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func enroll(args []string) error {
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	invitationText := flags.String("invitation", "", "one-time invitation token delivered by the agent operator")
	enrollmentAddress := flags.String("enrollment-address", "127.0.0.1:2223", "direct TCP or external stream enrollment endpoint")
	tailcatAddress := flags.String("tailcat-address", "", "Tailcat route for the enrollment listener")
	stream := flags.String("stream", "", "absolute path of external byte-stream executable")
	var streamArgs []string
	flags.Func("stream-arg", "one literal executable argument (repeat for each argument)", func(arg string) error {
		streamArgs = append(streamArgs, arg)
		return nil
	})
	sshAddress := flags.String("address", "127.0.0.1:2222", "logical SSH host and port for the known_hosts entry")
	outputDir := flags.String("output-dir", "shellless-enrollment", "new directory for the generated client identity and trust files")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *invitationText == "" || flags.NArg() != 0 {
		return errors.New("usage: shellless enroll -invitation TOKEN [-enrollment-address HOST:PORT] [-tailcat-address ROUTE] [-address SSH_HOST:PORT] [-output-dir DIR]")
	}
	if *tailcatAddress != "" && (*stream != "" || len(streamArgs) != 0) {
		return errors.New("Tailcat and external stream transports cannot be combined")
	}
	if _, _, err := net.SplitHostPort(*sshAddress); err != nil {
		return fmt.Errorf("invalid SSH address: %w", err)
	}
	if *tailcatAddress == "" {
		if _, _, err := net.SplitHostPort(*enrollmentAddress); err != nil && *stream == "" {
			return fmt.Errorf("invalid enrollment address: %w", err)
		}
	}
	if err := prepareEnrollmentOutput(*outputDir); err != nil {
		return err
	}
	in, err := enrollment.ParseInvitation(*invitationText)
	if err != nil {
		return err
	}
	var conn net.Conn
	if *tailcatAddress != "" {
		_, portText, err := net.SplitHostPort(*enrollmentAddress)
		if err != nil {
			return fmt.Errorf("invalid enrollment port: %w", err)
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 {
			return errors.New("Tailcat enrollment requires a nonzero port")
		}
		conn, err = transport.DialTailcat(context.Background(), *tailcatAddress, uint16(port))
	} else {
		conn, err = transport.Dial(*enrollmentAddress, *stream, streamArgs)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	clientKey, err := ssh.NewPublicKey(public)
	if err != nil {
		return err
	}
	identity, err := enrollment.Client(conn, in, clientKey)
	if err != nil {
		return err
	}
	return writeEnrollmentBundle(*outputDir, *sshAddress, private, identity)
}

func writeEnrollmentBundle(outputDir, sshAddress string, private ed25519.PrivateKey, identity enrollment.Identity) error {
	if outputDir == "" || filepath.Clean(outputDir) == "." {
		return errors.New("output directory must name a new directory")
	}
	if _, err := os.Lstat(outputDir); err == nil {
		return errors.New("output directory already exists; refusing to replace local identity data")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(outputDir)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	tempDir, err := os.MkdirTemp(parent, ".shellless-enroll-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)
	if err := os.Chmod(tempDir, 0700); err != nil {
		return err
	}
	privateBlock, err := ssh.MarshalPrivateKey(private, "shellless-client")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tempDir, "client-key"), pem.EncodeToMemory(privateBlock), 0600); err != nil {
		return err
	}
	knownHostsLine := knownhosts.Line([]string{sshAddress}, identity.HostKey) + "\n"
	if err := os.WriteFile(filepath.Join(tempDir, "known_hosts"), []byte(knownHostsLine), 0600); err != nil {
		return err
	}
	receiptPublic, err := ssh.NewPublicKey(ed25519.PublicKey(identity.ReceiptKey))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tempDir, "receipt-key.pub"), ssh.MarshalAuthorizedKey(receiptPublic), 0644); err != nil {
		return err
	}
	metadata, err := json.Marshal(struct {
		Version            int    `json:"version"`
		EndpointID         string `json:"endpoint_id"`
		SSHAddress         string `json:"ssh_address"`
		HostKey            string `json:"host_key"`
		ReceiptKey         string `json:"receipt_key"`
		HostFingerprint    string `json:"host_fingerprint"`
		ReceiptFingerprint string `json:"receipt_fingerprint"`
	}{
		Version: 1, EndpointID: identity.EndpointID, SSHAddress: sshAddress,
		HostKey:            string(ssh.MarshalAuthorizedKey(identity.HostKey)),
		ReceiptKey:         string(ssh.MarshalAuthorizedKey(receiptPublic)),
		HostFingerprint:    ssh.FingerprintSHA256(identity.HostKey),
		ReceiptFingerprint: ssh.FingerprintSHA256(receiptPublic),
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tempDir, "endpoint.json"), metadata, 0644); err != nil {
		return err
	}
	if err := os.Rename(tempDir, outputDir); err != nil {
		return err
	}
	parentDir, err := os.Open(parent)
	if err != nil {
		return err
	}
	defer parentDir.Close()
	return parentDir.Sync()
}

func prepareEnrollmentOutput(outputDir string) error {
	if outputDir == "" || filepath.Clean(outputDir) == "." {
		return errors.New("output directory must name a new directory")
	}
	if _, err := os.Lstat(outputDir); err == nil {
		return errors.New("output directory already exists; refusing to replace local identity data")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.MkdirAll(filepath.Dir(outputDir), 0700)
}
