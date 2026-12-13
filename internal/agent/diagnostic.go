package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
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
	auditMu    sync.Mutex
}

func NewHandler(state *State, policy authorization.Policy, authorityKey ed25519.PublicKey, receiptKey ed25519.PrivateKey) (*Handler, error) {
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
	authorityID, err := authorization.AuthorityID(authorityKey)
	if err != nil {
		return nil, err
	}
	epoch := fmt.Sprintf("%020d", policy.Epoch)
	if err := state.bindPolicy(policy.Realm, policy.Target, epoch, digest, authorityID); err != nil {
		return nil, err
	}
	return &Handler{state: state, policy: policy, receiptKey: receiptKey, epoch: epoch, digest: digest}, nil
}

func (h *Handler) Serve(stream io.ReadWriter) error {
	var request protocol.Submission
	if err := protocol.ReadFrame(stream, &request); err != nil {
		return err
	}
	response, _ := h.submit(request)
	return protocol.WriteFrame(stream, response)
}

func (h *Handler) ServeAudited(stream io.ReadWriter) error {
	var request protocol.Submission
	if err := protocol.ReadFrame(stream, &request); err != nil {
		return err
	}
	response, link := h.submit(request)
	if response.Result != nil && link == nil {
		response = protocol.Response{Error: "stored receipt predates audit links; retrieve an audit export before relying on it"}
	}
	return protocol.WriteFrame(stream, protocol.AuditedResponse{Response: response, AuditLink: link})
}

func (h *Handler) submit(request protocol.Submission) (protocol.Response, *protocol.Signed[protocol.AuditLink]) {
	fail := func(message string) (protocol.Response, *protocol.Signed[protocol.AuditLink]) {
		return protocol.Response{Error: message}, nil
	}
	approval, err := h.policy.Authorize(request, time.Now())
	if err != nil {
		return fail(err.Error())
	}
	proposal := request.Proposal.Body
	operation, ok := h.policy.Operations[proposal.Operation]
	if !ok || (operation.Executable == "" && (proposal.Operation != "uptime" || len(proposal.Arguments) != 0)) {
		return fail("unsupported diagnostic")
	}
	reserved, previous, err := h.state.reserve(proposal.ID, approval.Proposal, h.epoch, h.digest)
	if err != nil {
		return fail("could not reserve request")
	}
	if !reserved {
		if len(previous) == 0 {
			return fail("request already reserved; result pending or indeterminate")
		}
		var result protocol.Result
		if err := json.Unmarshal(previous, &result); err != nil {
			return fail("stored receipt unavailable")
		}
		link, err := h.state.AuditLinkForReceipt(result.Receipt)
		if errors.Is(err, sql.ErrNoRows) {
			return protocol.Response{Result: &result}, nil
		}
		if err != nil {
			return fail("stored audit link unavailable")
		}
		return protocol.Response{Result: &result}, link
	}
	result, err := h.diagnose(proposal, approval, operation)
	if err != nil {
		return fail("could not create receipt")
	}
	result, link, err := h.finalize(proposal.ID, approval.Proposal, result)
	if err != nil {
		return fail("could not persist receipt; request will not be executed again")
	}
	return protocol.Response{Result: &result}, &link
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
		runtimeOperation := operation
		if proposal.Executable != "" {
			runtimeOperation.Executable = proposal.Executable
		}
		runtimeOperation.Arguments = proposal.Arguments
		run := execution.RunReadonly(ctx, runtimeOperation)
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
	result.Receipt.Body = protocol.Receipt{
		Version: protocol.Version, Realm: proposal.Realm, Target: proposal.Target,
		Proposal: approval.Proposal, Decisions: approval.Decisions, Outcome: outcome, ExitCode: &exitCode,
		CompletedAt: time.Now().Unix(), Stdout: sha256.Sum256(result.Stdout), Stderr: sha256.Sum256(result.Stderr),
	}
	return result, nil
}

func (h *Handler) finalize(id string, proposalDigest [32]byte, result protocol.Result) (protocol.Result, protocol.Signed[protocol.AuditLink], error) {
	h.auditMu.Lock()
	defer h.auditMu.Unlock()
	sequence, previous, err := h.state.nextAuditSequence()
	if err != nil {
		return protocol.Result{}, protocol.Signed[protocol.AuditLink]{}, err
	}
	signed, err := result.Receipt.Body.Sign(h.receiptKey)
	if err != nil {
		return protocol.Result{}, protocol.Signed[protocol.AuditLink]{}, err
	}
	result.Receipt = signed
	receiptDigest, err := protocol.Digest(signed)
	if err != nil {
		return protocol.Result{}, protocol.Signed[protocol.AuditLink]{}, err
	}
	link, err := (protocol.AuditLink{
		Version: 2, Realm: signed.Body.Realm, Target: signed.Body.Target,
		Receipt: receiptDigest, Sequence: sequence, Previous: previous,
	}).Sign(h.receiptKey)
	if err != nil {
		return protocol.Result{}, protocol.Signed[protocol.AuditLink]{}, err
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return protocol.Result{}, protocol.Signed[protocol.AuditLink]{}, err
	}
	if err := h.state.finishAudit(id, proposalDigest, encoded, signed, link); err != nil {
		return protocol.Result{}, protocol.Signed[protocol.AuditLink]{}, err
	}
	return result, link, nil
}
