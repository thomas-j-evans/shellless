package main

import (
	"context"
	"errors"
	"flag"
	"net"
	"strconv"

	"github.com/thomas-j-evans/shellless/internal/transport"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type connectionFlags struct {
	address    string
	identity   string
	hosts      string
	stream     string
	streamArgs []string
	tailcat    string
}

func registerConnection(flags *flag.FlagSet) *connectionFlags {
	options := new(connectionFlags)
	flags.StringVar(&options.address, "address", "127.0.0.1:2222", "logical agent host and port for SSH host verification")
	flags.StringVar(&options.identity, "identity", "", "client SSH private key")
	flags.StringVar(&options.hosts, "known-hosts", "", "trusted SSH known_hosts file")
	flags.StringVar(&options.stream, "stream", "", "absolute path of external byte-stream executable")
	flags.StringVar(&options.tailcat, "tailcat-address", "", "Tailcat address of the agent")
	flags.Func("stream-arg", "one literal executable argument (repeat for each argument)", func(arg string) error {
		options.streamArgs = append(options.streamArgs, arg)
		return nil
	})
	return options
}

func (o *connectionFlags) connect() (net.Conn, *ssh.ClientConfig, error) {
	if _, _, err := net.SplitHostPort(o.address); err != nil {
		return nil, nil, err
	}
	hostKey, err := knownhosts.New(o.hosts)
	if err != nil {
		return nil, nil, err
	}
	signer, err := transport.LoadSigner(o.identity)
	if err != nil {
		return nil, nil, err
	}
	if o.tailcat != "" && (o.stream != "" || len(o.streamArgs) != 0) {
		return nil, nil, errors.New("Tailcat and external stream transports cannot be combined")
	}
	var conn net.Conn
	if o.tailcat != "" {
		_, portString, err := net.SplitHostPort(o.address)
		if err != nil {
			return nil, nil, err
		}
		port, err := strconv.ParseUint(portString, 10, 16)
		if err != nil || port == 0 {
			return nil, nil, errors.New("Tailcat transport requires a nonzero TCP port in -address")
		}
		conn, err = transport.DialTailcat(context.Background(), o.tailcat, uint16(port))
	} else {
		conn, err = transport.Dial(o.address, o.stream, o.streamArgs)
	}
	if err != nil {
		return nil, nil, err
	}
	return conn, &ssh.ClientConfig{
		User: "shellless", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: hostKey,
	}, nil
}
