package transport

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/tailscale/tailcat"
)

// ListenTailcat exposes a TCP listener through Tailcat and returns its address
// for out-of-band delivery to the client.
func ListenTailcat(ctx context.Context, port uint16) (net.Listener, string, error) {
	listeners, address, err := ListenTailcatPorts(ctx, port)
	if err != nil {
		return nil, "", err
	}
	return listeners[0], address, nil
}

// ListenTailcatPorts exposes multiple TCP ports through one Tailcat endpoint.
// The listeners share a server lifetime; closing any listener closes the
// Tailcat server and therefore all of the listeners.
func ListenTailcatPorts(ctx context.Context, ports ...uint16) ([]net.Listener, string, error) {
	if len(ports) == 0 {
		return nil, "", fmt.Errorf("at least one Tailcat port is required")
	}
	for _, port := range ports {
		if port == 0 {
			return nil, "", fmt.Errorf("Tailcat port must be nonzero")
		}
	}
	server := &tailcat.Server{Logf: discardTailcatLog}
	listeners := make([]net.Listener, 0, len(ports))
	owner := &tailcatOwner{server: server}
	for _, port := range ports {
		listener, err := server.Listen(ctx, "tcp", ":"+strconv.Itoa(int(port)))
		if err != nil {
			_ = server.Close()
			return nil, "", err
		}
		listeners = append(listeners, &tailcatListener{Listener: listener, owner: owner})
	}
	return listeners, fmt.Sprint(server.TailcatAddr()), nil
}

// DialTailcat opens a TCP connection to a port on a Tailcat server.
func DialTailcat(ctx context.Context, address string, port uint16) (net.Conn, error) {
	client := tailcat.NewClient(tailcat.Addr(address))
	client.Logf = discardTailcatLog
	conn, err := client.DialTCPPort(ctx, port)
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return &tailcatConn{Conn: conn, client: client}, nil
}

func discardTailcatLog(string, ...any) {}

type tailcatListener struct {
	net.Listener
	owner *tailcatOwner
}

func (l *tailcatListener) Close() error {
	listenerErr := l.Listener.Close()
	serverErr := l.owner.Close()
	if listenerErr != nil {
		return listenerErr
	}
	return serverErr
}

type tailcatOwner struct {
	server *tailcat.Server
	once   sync.Once
	err    error
}

func (o *tailcatOwner) Close() error {
	o.once.Do(func() { o.err = o.server.Close() })
	return o.err
}

type tailcatConn struct {
	net.Conn
	client *tailcat.Client
}

func (c *tailcatConn) Close() error {
	connErr := c.Conn.Close()
	clientErr := c.client.Close()
	if connErr != nil {
		return connErr
	}
	return clientErr
}
