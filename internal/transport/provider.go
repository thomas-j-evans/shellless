package transport

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// Dial opens either a direct TCP connection or an explicitly configured
// executable whose stdin and stdout carry the SSH byte stream.
func Dial(address, executable string, args []string) (net.Conn, error) {
	if executable == "" {
		if len(args) != 0 {
			return nil, errors.New("stream arguments require a stream executable")
		}
		return net.DialTimeout("tcp", address, 5*time.Second)
	}
	if !filepath.IsAbs(executable) {
		return nil, errors.New("stream executable must be an absolute path")
	}

	command := exec.Command(executable, args...)
	command.Stderr = os.Stderr
	stdin, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		stdin.Close()
		return nil, err
	}
	if err := command.Start(); err != nil {
		stdin.Close()
		stdout.Close()
		return nil, err
	}

	local, relay := net.Pipe()
	done := make(chan struct{})
	conn := &providerConn{Conn: local, remote: providerAddr(address), stop: func() {
		relay.Close()
		stdin.Close()
		stdout.Close()
		command.Process.Kill()
		<-done
	}}
	go func() {
		defer stdin.Close()
		_, _ = io.Copy(stdin, relay)
	}()
	go func() {
		defer close(done)
		_, _ = io.Copy(relay, stdout)
		relay.Close()
		_ = command.Wait()
	}()
	return conn, nil
}

type providerConn struct {
	net.Conn
	remote providerAddr
	once   sync.Once
	stop   func()
}

func (c *providerConn) RemoteAddr() net.Addr { return c.remote }

type providerAddr string

func (p providerAddr) Network() string { return "shellless-stream" }
func (p providerAddr) String() string  { return string(p) }

func (c *providerConn) Close() error {
	c.once.Do(c.stop)
	return c.Conn.Close()
}
