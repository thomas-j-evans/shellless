package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/thomas-j-evans/shellless/internal/protocol"
	"github.com/thomas-j-evans/shellless/internal/transport"
	"golang.org/x/term"
)

func openMonitor(args []string) error {
	flags := flag.NewFlagSet("monitor", flag.ContinueOnError)
	options := registerConnection(flags)
	receiptPath := flags.String("receipt-key", "", "trusted agent Ed25519 public receipt key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if options.identity == "" || options.hosts == "" || *receiptPath == "" || flags.NArg() < 2 || flags.NArg() > 17 {
		return errors.New("usage: shellless monitor -identity KEY -known-hosts FILE -receipt-key PUBLIC_KEY PROPOSAL DECISION...")
	}
	in, err := readSubmission(flags.Args())
	if err != nil {
		return err
	}
	receiptKey, err := loadReceiptKey(*receiptPath)
	if err != nil {
		return err
	}
	t := int(os.Stdin.Fd())
	if !term.IsTerminal(t) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New("monitor requires a local terminal on stdin and stdout")
	}
	size, err := terminalSize(t)
	if err != nil {
		return err
	}
	conn, config, err := options.connect()
	if err != nil {
		return err
	}
	stream, err := transport.OpenStream(conn, config, options.address, transport.AuditedMonitorSubsystem)
	if err != nil {
		return err
	}
	defer stream.Close()
	old, err := term.MakeRaw(t)
	if err != nil {
		return err
	}
	defer term.Restore(t, old)
	if err := protocol.WriteFrame(stream, protocol.MonitorRequest{
		Submission: in.request, Rows: size.Rows, Cols: size.Cols,
	}); err != nil {
		return err
	}

	done := make(chan struct{})
	defer close(done)
	var mu sync.Mutex
	send := func(input protocol.MonitorInput) error {
		mu.Lock()
		defer mu.Unlock()
		return protocol.WriteFrame(stream, input)
	}
	go func() {
		var buffer [4096]byte
		for {
			n, err := os.Stdin.Read(buffer[:])
			if n > 0 && send(protocol.MonitorInput{Data: buffer[:n]}) != nil {
				return
			}
			if err != nil {
				stream.Close()
				return
			}
		}
	}()
	go followSize(done, t, size, send)

	output := sha256.New()
	total := 0
	for {
		var event protocol.AuditedMonitorEvent
		if err := protocol.ReadFrame(stream, &event); err != nil {
			return err
		}
		if event.Error != "" {
			return errors.New(event.Error)
		}
		if event.Receipt != nil {
			if err := in.verifyReceipt(*event.Receipt, receiptKey); err != nil {
				return err
			}
			if event.AuditLink == nil || verifyAuditLink(*event.AuditLink, *event.Receipt, receiptKey) != nil {
				return errors.New("monitor receipt has no valid audit link")
			}
			var hash [32]byte
			copy(hash[:], output.Sum(nil))
			if event.Stored && total == 0 {
				fmt.Fprint(os.Stderr, "\r\nStored receipt for an earlier session\r\n")
			} else if event.Stored || event.Receipt.Body.Stdout != hash {
				return errors.New("receipt does not match monitor output")
			}
			if err := term.Restore(t, old); err != nil {
				return err
			}
			return json.NewEncoder(os.Stderr).Encode(protocol.AuditedResponse{
				Response:  protocol.Response{Result: &protocol.Result{Receipt: *event.Receipt}},
				AuditLink: event.AuditLink,
			})
		}
		if len(event.Data) == 0 || len(event.Data) > 4096 || total+len(event.Data) > protocol.MonitorOutputLimit {
			return errors.New("invalid monitor output frame")
		}
		total += len(event.Data)
		output.Write(event.Data)
		if _, err := os.Stdout.Write(event.Data); err != nil {
			return err
		}
	}
}

func terminalSize(fd int) (protocol.MonitorInput, error) {
	cols, rows, err := term.GetSize(fd)
	if err != nil {
		return protocol.MonitorInput{}, err
	}
	if rows < 1 || cols < 1 || rows > 512 || cols > 512 {
		return protocol.MonitorInput{}, errors.New("unsupported terminal size")
	}
	return protocol.MonitorInput{Rows: uint16(rows), Cols: uint16(cols)}, nil
}

func followSize(done <-chan struct{}, fd int, previous protocol.MonitorInput, send func(protocol.MonitorInput) error) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
		}
		size, err := terminalSize(fd)
		if err == nil && (size.Rows != previous.Rows || size.Cols != previous.Cols) {
			if err := send(size); err != nil {
				return
			}
			previous = size
		}
	}
}
