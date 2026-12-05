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
	fail := func(message string) error {
		return protocol.WriteFrame(stream, protocol.MonitorEvent{Error: message})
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
				return protocol.WriteFrame(stream, protocol.MonitorEvent{Receipt: &result.Receipt, Stored: true})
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
				if sendErr = protocol.WriteFrame(stream, protocol.MonitorEvent{Data: buf[:n]}); sendErr != nil {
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
	receipt, err := (protocol.Receipt{
		Version: protocol.Version, Realm: proposal.Realm, Target: proposal.Target, Proposal: approval.Proposal,
		Decisions: approval.Decisions, Outcome: outcome, ExitCode: exitCode, CompletedAt: time.Now().Unix(),
		Stdout: stdout, Stderr: sha256.Sum256(nil), Truncated: truncated,
	}).Sign(h.receiptKey)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(protocol.Result{Receipt: receipt})
	if err != nil {
		return err
	}
	if err := h.state.finish(proposal.ID, approval.Proposal, encoded); err != nil {
		return fail("could not persist monitor receipt")
	}
	if sendErr != nil {
		return sendErr
	}
	return protocol.WriteFrame(stream, protocol.MonitorEvent{Receipt: &receipt})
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
