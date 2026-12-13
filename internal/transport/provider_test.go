package transport

import (
	"io"
	"net"
	"os/exec"
	"testing"
	"time"
)

func TestDialDirectTCP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	conn, err := Dial(listener.Addr().String(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("direct tcp")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("direct tcp"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "direct tcp" {
		t.Fatalf("echo = %q", got)
	}
}

func TestDialExternalStreamProvider(t *testing.T) {
	cat, err := exec.LookPath("cat")
	if err != nil {
		t.Skip("cat is unavailable")
	}
	conn, err := Dial("test-stream", cat, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("external stream")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("external stream"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "external stream" {
		t.Fatalf("echo = %q", got)
	}
}
