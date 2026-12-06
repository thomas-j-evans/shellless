package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/thomas-j-evans/shellless/internal/authorization"
	"github.com/thomas-j-evans/shellless/internal/execution"
	"github.com/thomas-j-evans/shellless/internal/protocol"
)

type Handler struct {
	state      *State
	policy     authorization.Policy
	receiptKey ed25519.PrivateKey
	epoch      string
	digest     string
}

func NewHandler(state *State, policy authorization.Policy, receiptKey ed25519.PrivateKey) (*Handler, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("agent execution is supported on Linux")
	}
	if len(receiptKey) != ed25519.PrivateKeySize || policy.Epoch == 0 ||
		policy.Realm == "" || policy.Target == "" || policy.ExpiresAt <= time.Now().Unix() {
		return nil, errors.New("invalid receipt key or endpoint policy")
	}
	digest, err := policy.Digest()
	if err != nil {
		return nil, err
	}
	epoch := fmt.Sprintf("%020d", policy.Epoch)
	if err := state.bindPolicy(policy.Realm, policy.Target, epoch, digest); err != nil {
		return nil, err
	}
	return &Handler{state: state, policy: policy, receiptKey: receiptKey, epoch: epoch, digest: digest}, nil
}

func (h *Handler) Serve(stream io.ReadWriter) error {
	var request protocol.Submission
	if err := protocol.ReadFrame(stream, &request); err != nil {
		return err
	}
	return protocol.WriteFrame(stream, h.submit(request))
}

func (h *Handler) submit(request protocol.Submission) protocol.Response {
	approval, err := h.policy.Authorize(request, time.Now())
	if err != nil {
		return protocol.Response{Error: err.Error()}
	}
	proposal := request.Proposal.Body
	operation, ok := h.policy.Operations[proposal.Operation]
	if !ok || (operation.Executable == "" && (proposal.Operation != "uptime" || len(proposal.Arguments) != 0)) {
		return protocol.Response{Error: "unsupported diagnostic"}
	}
	reserved, previous, err := h.state.reserve(proposal.ID, approval.Proposal, h.epoch, h.digest)
	if err != nil {
		return protocol.Response{Error: "could not reserve request"}
	}
	if !reserved {
		if len(previous) == 0 {
			return protocol.Response{Error: "request already reserved; result pending or indeterminate"}
		}
		var result protocol.Result
		if err := json.Unmarshal(previous, &result); err != nil {
			return protocol.Response{Error: "stored receipt unavailable"}
		}
		return protocol.Response{Result: &result}
	}
	result, err := h.diagnose(proposal, approval, operation)
	if err != nil {
		return protocol.Response{Error: "could not create receipt"}
	}
	encoded, err := json.Marshal(result)
	if err != nil || h.state.finish(proposal.ID, approval.Proposal, encoded) != nil {
		return protocol.Response{Error: "could not persist receipt; request will not be executed again"}
	}
	return protocol.Response{Result: &result}
}

func (h *Handler) diagnose(proposal protocol.Proposal, approval authorization.Authorized, operation authorization.Operation) (protocol.Result, error) {
	var result protocol.Result
	exitCode := 0
	outcome := "completed"
	if operation.Executable != "" {
		deadline := time.Now().Add(time.Duration(operation.TimeoutSeconds) * time.Second)
		for _, expiry := range []int64{proposal.ExpiresAt, h.policy.ExpiresAt} {
			if limit := time.Unix(expiry, 0); limit.Before(deadline) {
				deadline = limit
			}
		}
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		run := execution.RunReadonly(ctx, operation)
		cancel()
		result.Stdout, result.Stderr, exitCode, outcome = run.Stdout, run.Stderr, run.Code, run.State
	} else {
		file, err := os.Open("/proc/uptime")
		if err == nil {
			result.Stdout, err = io.ReadAll(io.LimitReader(file, 4096))
			file.Close()
		}
		if err != nil {
			exitCode = 1
			outcome = "failed"
			result.Stderr = []byte("unable to read Linux uptime\n")
		}
	}
	receipt, err := (protocol.Receipt{
		Version: protocol.Version, Realm: proposal.Realm, Target: proposal.Target,
		Proposal: approval.Proposal, Decisions: approval.Decisions, Outcome: outcome, ExitCode: &exitCode,
		CompletedAt: time.Now().Unix(), Stdout: sha256.Sum256(result.Stdout), Stderr: sha256.Sum256(result.Stderr),
	}).Sign(h.receiptKey)
	result.Receipt = receipt
	return result, err
}
