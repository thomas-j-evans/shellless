package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"time"

	"github.com/thomas-j-evans/shellless/internal/monitor"
	"github.com/thomas-j-evans/shellless/internal/protocol"
)

// ServeMonitor authorizes and reserves an interactive monitor session before
// allocating a PTY. The persisted result contains the receipt and output digest.
func (h *Handler) ServeMonitor(stream io.ReadWriter) error {
	return h.serveMonitor(stream, false)
}

func (h *Handler) ServeMonitorAudited(stream io.ReadWriter) error {
	return h.serveMonitor(stream, true)
}

func (h *Handler) serveMonitor(stream io.ReadWriter, audited bool) error {
	writeEvent := func(data []byte, message string, receipt *protocol.Signed[protocol.Receipt], link *protocol.Signed[protocol.AuditLink], stored bool) error {
		if audited {
			return protocol.WriteFrame(stream, protocol.AuditedMonitorEvent{Data: data, Error: message, Receipt: receipt, AuditLink: link, Stored: stored})
		}
		return protocol.WriteFrame(stream, protocol.MonitorEvent{Data: data, Error: message, Receipt: receipt, Stored: stored})
	}
	fail := func(message string) error {
		return writeEvent(nil, message, nil, nil, false)
	}
	var request protocol.MonitorRequest
	if err := protocol.ReadFrame(stream, &request); err != nil {
		return err
	}
	submission := request.Submission
	proposal := submission.Proposal.Body
	approval, err := h.policy.Authorize(submission, time.Now())
	if err != nil {
		return fail(err.Error())
	}
	if proposal.Operation != "htop" || len(proposal.Arguments) != 0 ||
		request.Rows == 0 || request.Cols == 0 || request.Rows > 512 || request.Cols > 512 {
		return fail("unsupported monitor operation or terminal size")
	}
	reserved, previous, err := h.state.reserve(proposal.ID, approval.Proposal, h.epoch, h.digest)
	if err != nil {
		return fail("could not reserve monitor")
	}
	if !reserved {
		if len(previous) > 0 {
			var result protocol.Result
			if err := json.Unmarshal(previous, &result); err == nil {
				link, linkErr := h.state.AuditLinkForReceipt(result.Receipt)
				if audited && linkErr != nil {
					return fail("stored audit link unavailable")
				}
				return writeEvent(nil, "", &result.Receipt, link, true)
			}
		}
		return fail("monitor already reserved; result pending or indeterminate")
	}

	deadline := time.Now().Add(time.Minute)
	for _, expiry := range []int64{proposal.ExpiresAt, h.policy.ExpiresAt} {
		if limit := time.Unix(expiry, 0); limit.Before(deadline) {
			deadline = limit
		}
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	session, err := monitor.Start(ctx, request.Rows, request.Cols)
	output := sha256.New()
	outcome := "failed"
	var exitCode *int
	var sendErr error
	truncated := false
	if err == nil {
		defer session.Terminal.Close()
		go monitorInput(stream, session, cancel)
		buf := make([]byte, 4096)
		total := 0
		for {
			n, readErr := session.Terminal.Read(buf)
			if n > 0 {
				if total+n > protocol.MonitorOutputLimit {
					truncated = true
					cancel()
					break
				}
				total += n
				if sendErr = writeEvent(buf[:n], "", nil, nil, false); sendErr != nil {
					cancel()
					break
				}
				output.Write(buf[:n])
			}
			if readErr != nil {
				break
			}
		}
		waitErr := session.Wait()
		switch {
		case truncated:
			outcome = "output-limit"
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			outcome = "timed-out"
		case ctx.Err() != nil:
			outcome = "disconnected"
		case waitErr == nil:
			code := 0
			exitCode = &code
			outcome = "completed"
		default:
			var exited *exec.ExitError
			if errors.As(waitErr, &exited) {
				code := exited.ExitCode()
				exitCode = &code
			}
		}
	}

	var stdout [32]byte
	copy(stdout[:], output.Sum(nil))
	receiptBody := protocol.Receipt{
		Version: protocol.Version, Realm: proposal.Realm, Target: proposal.Target, Proposal: approval.Proposal,
		Decisions: approval.Decisions, Outcome: outcome, ExitCode: exitCode, CompletedAt: time.Now().Unix(),
		Stdout: stdout, Stderr: sha256.Sum256(nil), Truncated: truncated,
	}
	finalized, link, err := h.finalize(proposal.ID, approval.Proposal, protocol.Result{
		Receipt: protocol.Signed[protocol.Receipt]{Body: receiptBody},
	})
	if err != nil {
		return err
	}
	receipt := finalized.Receipt
	if sendErr != nil {
		return sendErr
	}
	return writeEvent(nil, "", &receipt, &link, false)
}

func monitorInput(stream io.Reader, session *monitor.Session, cancel context.CancelFunc) {
	defer cancel()
	for {
		var input protocol.MonitorInput
		if err := protocol.ReadFrame(stream, &input); err != nil {
			return
		}
		if len(input.Data) > 4096 || (len(input.Data) > 0 && (input.Rows != 0 || input.Cols != 0)) {
			return
		}
		if len(input.Data) > 0 {
			if _, err := session.Terminal.Write(input.Data); err != nil {
				return
			}
		} else if err := session.Resize(input.Rows, input.Cols); err != nil {
			return
		}
	}
}
