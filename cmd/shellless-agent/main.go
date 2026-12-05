package main

import (
	"flag"
	"io"
	"log"
	"net"
	"os"

	"github.com/thomas-j-evans/shellless/internal/agent"
	"github.com/thomas-j-evans/shellless/internal/authorization"
	"github.com/thomas-j-evans/shellless/internal/localfiles"
	"github.com/thomas-j-evans/shellless/internal/transport"
	"golang.org/x/crypto/ssh"
)

func main() {
	address := flag.String("listen", "127.0.0.1:2222", "address to listen on")
	hostKey := flag.String("host-key", "", "agent SSH private key")
	clientKey := flag.String("client-key", "", "authorized client SSH public key")
	policyPath := flag.String("policy", "", "endpoint policy file")
	receiptPath := flag.String("receipt-key", "", "agent Ed25519 private receipt key")
	statePath := flag.String("state", "", "agent replay database")
	initState := flag.Bool("init-state", false, "create and enroll a new state database, then exit")
	monitorEnabled := flag.Bool("enable-monitor", false, "enable the confined Linux htop profile")
	flag.Parse()
	var submit, monitor, lookup func(io.ReadWriter) error
	if *policyPath != "" || *receiptPath != "" || *statePath != "" || *initState || *monitorEnabled {
		if *policyPath == "" || *receiptPath == "" || *statePath == "" {
			log.Fatal("diagnostics require -policy, -receipt-key and -state")
		}
		var policy authorization.Policy
		if err := localfiles.LoadJSON(*policyPath, &policy); err != nil {
			log.Fatal(err)
		}
		receiptKey, err := localfiles.SigningKey(*receiptPath)
		if err != nil {
			log.Fatal(err)
		}
		state, err := agent.OpenState(*statePath, *initState)
		if err != nil {
			log.Fatal(err)
		}
		defer state.Close()
		handler, err := agent.NewHandler(state, policy, receiptKey)
		if err != nil {
			log.Fatal(err)
		}
		if *initState {
			return
		}
		submit = handler.Serve
		lookup = handler.ServeLookup
		if *monitorEnabled {
			monitor = handler.ServeMonitor
		}
	}
	if *hostKey == "" || *clientKey == "" || flag.NArg() != 0 {
		log.Fatal("usage: shellless-agent -host-key PRIVATE_KEY -client-key PUBLIC_KEY [-listen HOST:PORT]")
	}
	host, err := transport.LoadSigner(*hostKey)
	if err != nil {
		log.Fatal(err)
	}
	data, err := os.ReadFile(*clientKey)
	if err != nil {
		log.Fatal(err)
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil || len(options) != 0 || len(rest) != 0 {
		log.Fatal("client-key must contain exactly one unadorned SSH public key")
	}
	config := transport.ServerConfig(host, key)
	listener, err := net.Listen("tcp", *address)
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	log.Printf("listening on %s", listener.Addr())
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
				if err := transport.Serve(conn, config, submit, monitor, lookup); err != nil {
					log.Printf("connection from %s: %v", conn.RemoteAddr(), err)
				}
			}()
		default:
			_ = conn.Close()
		}
	}
}
