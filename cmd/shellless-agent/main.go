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
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/thomas-j-evans/shellless/internal/agent"
	"github.com/thomas-j-evans/shellless/internal/authorization"
	"github.com/thomas-j-evans/shellless/internal/enrollment"
	"github.com/thomas-j-evans/shellless/internal/localfiles"
	"github.com/thomas-j-evans/shellless/internal/transport"
	"golang.org/x/crypto/ssh"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "install" {
		if err := installUserService(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 1 && !runningFromUserInstallPath() {
		if err := installUserService(nil); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "help" {
		fmt.Println("usage: shellless-agent install [-policy FILE] [-policy-authority-key FILE] [-transport tailcat|tcp] [-listen HOST:PORT] [-enrollment-listen HOST:PORT]")
		return
	}
	address := flag.String("listen", "127.0.0.1:2222", "address to listen on")
	transportMode := flag.String("transport", "tcp", "agent transport: tcp or tailcat")
	tailcatAddressFile := flag.String("tailcat-address-file", "", "write the generated Tailcat address to a private file")
	hostKey := flag.String("host-key", "", "agent SSH private key")
	clientKey := flag.String("client-key", "", "authorized client SSH public key")
	policyPath := flag.String("policy", "", "endpoint policy file")
	policyAuthorityPath := flag.String("policy-authority-key", "", "trusted policy authority Ed25519 public key")
	receiptPath := flag.String("receipt-key", "", "agent Ed25519 private receipt key")
	statePath := flag.String("state", "", "agent replay database")
	initState := flag.Bool("init-state", false, "create and enroll a new state database, then exit")
	initKeysDir := flag.String("init-keys", "", "create a new agent identity directory containing host and receipt keys, then exit")
	listClients := flag.Bool("list-enrolled-clients", false, "list enrolled SSH client fingerprints and exit")
	revokeClient := flag.String("revoke-client-fingerprint", "", "revoke one enrolled client by its SHA256 fingerprint and exit")
	exportAudit := flag.String("export-audit", "", "export the signed receipt chain to a new private file, or - for stdout")
	monitorEnabled := flag.Bool("enable-monitor", false, "enable the confined Linux htop profile")
	endpointID := flag.String("endpoint-id", "", "endpoint identity used for enrollment (defaults to policy target)")
	enrollEnabled := flag.Bool("enable-enrollment", false, "create a one-time enrollment invitation and listen for pairing")
	enrollListen := flag.String("enrollment-listen", "127.0.0.1:2223", "TCP address for enrollment; in Tailcat mode its port is exposed by Tailcat")
	enrollInfoFile := flag.String("enrollment-info-file", "", "write the one-time invitation to a private file")
	flag.Parse()
	if *initKeysDir != "" {
		if flag.NArg() != 0 {
			log.Fatal("-init-keys does not accept positional arguments")
		}
		if err := initializeKeys(*initKeysDir); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *initState && (*policyPath == "" || *policyAuthorityPath == "" || *receiptPath == "" || *statePath == "") {
		log.Fatal("-init-state requires -policy, -policy-authority-key, -receipt-key and -state")
	}
	var submit, monitor, lookup, auditedSubmit, auditedLookup, auditedMonitor func(io.ReadWriter) error
	var policy authorization.Policy
	var policyAuthority ed25519.PublicKey
	var state *agent.State
	var receiptPrivate ed25519.PrivateKey
	if *policyPath != "" {
		if *policyAuthorityPath == "" {
			log.Fatal("-policy requires -policy-authority-key")
		}
		loadedPolicy, loadedAuthority, err := localfiles.LoadSignedPolicyWithAuthority(*policyPath, *policyAuthorityPath)
		if err != nil {
			log.Fatal(err)
		}
		policy = loadedPolicy
		policyAuthority = loadedAuthority
	}
	if *endpointID == "" {
		*endpointID = policy.Target
	}
	if *enrollEnabled && (*policyPath == "" || *endpointID != policy.Target) {
		log.Fatal("enrollment endpoint ID must match the configured policy target")
	}
	if *statePath != "" {
		var err error
		state, err = agent.OpenState(*statePath, *initState)
		if err != nil {
			log.Fatal(err)
		}
		defer state.Close()
	}
	if *listClients || *revokeClient != "" || *exportAudit != "" {
		actions := 0
		for _, selected := range []bool{*listClients, *revokeClient != "", *exportAudit != ""} {
			if selected {
				actions++
			}
		}
		if state == nil || actions != 1 || flag.NArg() != 0 {
			log.Fatal("state administration requires -state and exactly one action")
		}
		if *exportAudit != "" {
			bundle, err := state.AuditBundle()
			if err != nil {
				log.Fatal(err)
			}
			output := os.Stdout
			if *exportAudit != "-" {
				output, err = os.OpenFile(*exportAudit, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if err != nil {
					log.Fatal(err)
				}
				defer output.Close()
			}
			encoder := json.NewEncoder(output)
			encoder.SetIndent("", "  ")
			if err := encoder.Encode(bundle); err != nil {
				log.Fatal(err)
			}
			return
		}
		keys, err := state.EnrolledClientKeys()
		if err != nil {
			log.Fatal(err)
		}
		if *listClients {
			for _, wireKey := range keys {
				key, err := ssh.ParsePublicKey(wireKey)
				if err != nil {
					log.Fatal("enrollment database contains an invalid SSH key")
				}
				fmt.Printf("%s %s\n", ssh.FingerprintSHA256(key), key.Type())
			}
			return
		}
		var selected []byte
		for _, wireKey := range keys {
			key, err := ssh.ParsePublicKey(wireKey)
			if err != nil {
				log.Fatal("enrollment database contains an invalid SSH key")
			}
			if ssh.FingerprintSHA256(key) == *revokeClient {
				if selected != nil {
					log.Fatal("fingerprint matched multiple enrolled clients")
				}
				selected = wireKey
			}
		}
		if selected == nil {
			log.Fatal("enrolled client fingerprint not found")
		}
		if err := state.RevokeEnrolledClient(selected); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Revoked enrolled client %s\n", *revokeClient)
		return
	}
	if *policyPath != "" || *receiptPath != "" || *initState || *monitorEnabled {
		if *policyPath == "" || *receiptPath == "" || state == nil {
			log.Fatal("diagnostics require -policy, -receipt-key and -state")
		}
		receiptKey, err := localfiles.SigningKey(*receiptPath)
		if err != nil {
			log.Fatal(err)
		}
		receiptPrivate = receiptKey
		handler, err := agent.NewHandler(state, policy, policyAuthority, receiptKey)
		if err != nil {
			log.Fatal(err)
		}
		if *initState {
			return
		}
		submit = handler.Serve
		auditedSubmit = handler.ServeAudited
		lookup = handler.ServeLookup
		auditedLookup = handler.ServeLookupAudited
		if *monitorEnabled {
			monitor = handler.ServeMonitor
			auditedMonitor = handler.ServeMonitorAudited
		}
	}
	if err := enableEnrollmentCheck(*enrollEnabled, state, *endpointID, *enrollInfoFile, *receiptPath); err != nil {
		log.Fatal(err)
	}
	if *hostKey == "" || (*clientKey == "" && !*enrollEnabled && state == nil) || flag.NArg() != 0 {
		log.Fatal("usage: shellless-agent -host-key PRIVATE_KEY [-client-key PUBLIC_KEY] [-listen HOST:PORT]")
	}
	host, err := transport.LoadSigner(*hostKey)
	if err != nil {
		log.Fatal(err)
	}
	var staticClientKey ssh.PublicKey
	staticClientKey, err = loadStaticClientKey(*clientKey, state != nil)
	if err != nil {
		log.Fatal(err)
	}
	config := transport.ServerConfigWithKeyCheck(host, func(key ssh.PublicKey) bool {
		if staticClientKey != nil && ssh.FingerprintSHA256(staticClientKey) == ssh.FingerprintSHA256(key) {
			return true
		}
		if state != nil {
			enrolled, err := state.HasEnrolledClient(key.Marshal())
			return err == nil && enrolled
		}
		return false
	})
	var listener, enrollmentListener net.Listener
	var tailcatAddress string
	switch *transportMode {
	case "tcp":
		listener, err = net.Listen("tcp", *address)
		if err == nil && *enrollEnabled {
			enrollmentListener, err = net.Listen("tcp", *enrollListen)
		}
	case "tailcat":
		sshPort, parseErr := parseListenPort(*address)
		if parseErr != nil {
			log.Fatal("Tailcat transport requires a nonzero TCP port in -listen")
		}
		ports := []uint16{sshPort}
		if *enrollEnabled {
			enrollPort, parseErr := parseListenPort(*enrollListen)
			if parseErr != nil || enrollPort == sshPort {
				log.Fatal("Tailcat enrollment requires a nonzero port distinct from -listen")
			}
			ports = append(ports, enrollPort)
		}
		var listeners []net.Listener
		listeners, tailcatAddress, err = transport.ListenTailcatPorts(context.Background(), ports...)
		if err == nil {
			listener = listeners[0]
			if *enrollEnabled {
				enrollmentListener = listeners[1]
			}
		}
		if err == nil {
			if *tailcatAddressFile != "" {
				if writeErr := writePrivateAddress(*tailcatAddressFile, tailcatAddress); writeErr != nil {
					_ = listener.Close()
					log.Fatal(writeErr)
				}
			} else {
				fmt.Fprintf(os.Stdout, "Tailcat address, share privately: %s\n", tailcatAddress)
			}
		}
	default:
		log.Fatalf("unsupported transport %q", *transportMode)
	}
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	if enrollmentListener != nil {
		defer enrollmentListener.Close()
		invitation, err := enrollment.NewInvitation(*endpointID)
		if err != nil {
			log.Fatal(err)
		}
		expiresAt := time.Now().Add(10 * time.Minute).Unix()
		if err := state.CreateInvitation(invitation.ID(), *endpointID, expiresAt); err != nil {
			log.Fatal(err)
		}
		token, err := invitation.String()
		if err != nil {
			log.Fatal(err)
		}
		info, err := json.Marshal(struct {
			EndpointID string `json:"endpoint_id"`
			Invitation string `json:"invitation"`
			ExpiresAt  int64  `json:"expires_at"`
		}{*endpointID, token, expiresAt})
		if err != nil {
			log.Fatal(err)
		}
		if err := writePrivateAddress(*enrollInfoFile, string(info)); err != nil {
			log.Fatal(err)
		}
		go serveEnrollment(enrollmentListener, invitation, expiresAt, host,
			receiptPrivate.Public().(ed25519.PublicKey), state, *enrollInfoFile)
		go expireInvitationInfo(expiresAt, *enrollInfoFile)
	}
	if *transportMode == "tailcat" {
		log.Printf("listening via Tailcat")
	} else {
		log.Printf("listening on %s via TCP", listener.Addr())
	}
	slots := make(chan struct{}, 32)
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				if err := transport.Serve(conn, config, submit, monitor, lookup, auditedSubmit, auditedLookup, auditedMonitor); err != nil {
					log.Printf("connection from %s: %v", conn.RemoteAddr(), err)
				}
			}()
		default:
			_ = conn.Close()
		}
	}
}

func loadStaticClientKey(path string, hasEnrollmentState bool) (ssh.PublicKey, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if hasEnrollmentState && os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil || len(options) != 0 || len(rest) != 0 {
		return nil, errors.New("client-key must contain exactly one unadorned SSH public key")
	}
	return key, nil
}

func enableEnrollmentCheck(enabled bool, state *agent.State, endpointID, infoFile, receiptPath string) error {
	if !enabled {
		return nil
	}
	if state == nil || endpointID == "" || infoFile == "" || receiptPath == "" {
		return fmt.Errorf("-enable-enrollment requires -state, -endpoint-id, -receipt-key and -enrollment-info-file")
	}
	return nil
}

func parseListenPort(address string) (uint16, error) {
	_, portString, err := net.SplitHostPort(address)
	if err != nil {
		return 0, err
	}
	port, err := strconv.ParseUint(portString, 10, 16)
	if err != nil || port == 0 {
		return 0, fmt.Errorf("invalid nonzero TCP port")
	}
	return uint16(port), nil
}

func initializeKeys(outputDir string) error {
	if filepath.Clean(outputDir) == "." {
		return fmt.Errorf("-init-keys requires a new directory path")
	}
	if _, err := os.Lstat(outputDir); err == nil {
		return fmt.Errorf("identity directory already exists; refusing to replace keys")
	} else if !os.IsNotExist(err) {
		return err
	}
	parent := filepath.Dir(outputDir)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	tempDir, err := os.MkdirTemp(parent, ".shellless-agent-keys-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)
	if err := os.Chmod(tempDir, 0700); err != nil {
		return err
	}
	hostPublicBytes, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	receiptPublicBytes, receiptPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	hostPublic, err := ssh.NewPublicKey(hostPublicBytes)
	if err != nil {
		return err
	}
	receiptPublic, err := ssh.NewPublicKey(receiptPublicBytes)
	if err != nil {
		return err
	}
	hostPrivateBlock, err := ssh.MarshalPrivateKey(hostPrivate, "shellless-agent-host")
	if err != nil {
		return err
	}
	receiptPrivateBlock, err := ssh.MarshalPrivateKey(receiptPrivate, "shellless-agent-receipt")
	if err != nil {
		return err
	}
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"host-key", pem.EncodeToMemory(hostPrivateBlock), 0600},
		{"receipt-key", pem.EncodeToMemory(receiptPrivateBlock), 0600},
		{"host-key.pub", ssh.MarshalAuthorizedKey(hostPublic), 0644},
		{"receipt-key.pub", ssh.MarshalAuthorizedKey(receiptPublic), 0644},
	}
	for _, file := range files {
		if err := writeSyncedFile(filepath.Join(tempDir, file.name), file.data, file.mode); err != nil {
			return err
		}
	}
	dir, err := os.Open(tempDir)
	if err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		dir.Close()
		return err
	}
	if err := dir.Close(); err != nil {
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

func writeSyncedFile(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

func serveEnrollment(listener net.Listener, invitation enrollment.Invitation, expiresAt int64, host ssh.Signer,
	receiptKey ed25519.PublicKey, state *agent.State, infoFile string) {
	slots := make(chan struct{}, 8)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer conn.Close()
			if time.Now().Unix() >= expiresAt {
				return
			}
			consumed, err := enrollment.Server(conn, invitation, host.PublicKey(), receiptKey, func(key ssh.PublicKey) error {
				return state.ConsumeInvitation(invitation.ID(), invitation.EndpointID, key.Marshal(), time.Now())
			})
			if consumed {
				_ = os.Remove(infoFile)
			}
			if err != nil {
				log.Printf("enrollment attempt failed: %v", err)
			}
		}()
	}
}

func expireInvitationInfo(expiresAt int64, infoFile string) {
	delay := time.Until(time.Unix(expiresAt, 0))
	if delay > 0 {
		time.Sleep(delay)
	}
	_ = os.Remove(infoFile)
}

func writePrivateAddress(path, address string) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".tailcat-address-*")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.WriteString(address + "\n"); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}
