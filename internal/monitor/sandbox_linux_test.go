package monitor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadOnlyHtop(t *testing.T) {
	if os.Getenv("SHELLLESS_TEST_MONITOR") != "1" {
		t.Skip("run on a Linux host provisioned with bubblewrap, htop and user namespaces")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	session, err := Start(ctx, 30, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Terminal.Close()
	if err := session.Resize(32, 110); err != nil {
		cancel()
		_ = session.Wait()
		t.Fatal(err)
	}
	var output bytes.Buffer
	buf := make([]byte, 4096)
	quit := false
	for {
		n, err := session.Terminal.Read(buf)
		output.Write(buf[:n])
		if !quit && bytes.Contains(output.Bytes(), []byte("Mem")) {
			quit = true
			if _, err := session.Terminal.Write([]byte("q")); err != nil {
				t.Error(err)
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, syscall.EIO) {
				t.Error(err)
			}
			break
		}
	}
	if err := session.Wait(); err != nil || !quit {
		t.Fatalf("htop failed to render and exit cleanly: %v, output %q", err, output.Bytes())
	}
}

func TestSandboxDeniesProcessControl(t *testing.T) {
	probe := os.Getenv("SHELLLESS_MONITOR_TEST_PROBE")
	if probe == "" {
		t.Skip("set SHELLLESS_MONITOR_TEST_PROBE to a compiled sandbox test fixture")
	}
	if !filepath.IsAbs(probe) {
		t.Fatal("fixture path must be absolute")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	filter, err := syscallFilter()
	if err != nil {
		t.Fatal(err)
	}
	defer filter.Close()
	output, err := sandbox(ctx, filter, probe).CombinedOutput()
	if err != nil || strings.TrimSpace(string(output)) != "monitor confinement verified" {
		t.Fatalf("sandbox probe: %v, output %q", err, output)
	}
}

func TestCancellationClosesMonitorTerminal(t *testing.T) {
	if os.Getenv("SHELLLESS_TEST_MONITOR") != "1" {
		t.Skip("run on a Linux host provisioned with bubblewrap, htop and user namespaces")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	session, err := Start(ctx, 30, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Terminal.Close()
	finished := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		var output bytes.Buffer
		var buf [4096]byte
		for output.Len() < 1<<20 {
			n, err := session.Terminal.Read(buf[:])
			output.Write(buf[:n])
			if err != nil {
				finished <- err
				return
			}
			if bytes.Contains(output.Bytes(), []byte("Mem")) {
				close(ready)
				_, err := io.Copy(io.Discard, session.Terminal)
				finished <- err
				return
			}
		}
		finished <- errors.New("monitor did not render")
	}()
	select {
	case <-ready:
	case err := <-finished:
		cancel()
		_ = session.Wait()
		t.Fatalf("monitor exited before cancellation: %v", err)
	case <-ctx.Done():
		_ = session.Wait()
		t.Fatal("monitor did not start")
	}
	cancel()
	if err := session.Wait(); err == nil {
		t.Error("cancelled monitor reported a successful exit")
	}
	select {
	case err := <-finished:
		if err != nil && !errors.Is(err, syscall.EIO) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled monitor retained its terminal")
	}
}
