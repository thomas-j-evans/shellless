package agent

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/thomas-j-evans/shellless/internal/protocol"
)

func (h *Handler) ServeLookup(stream io.ReadWriter) error {
	nonce, err := protocol.NewRequestID()
	if err != nil {
		return err
	}
	if err := protocol.WriteFrame(stream, protocol.LookupChallenge{Nonce: nonce}); err != nil {
		return err
	}
	var query protocol.LookupRequest
	if err := protocol.ReadFrame(stream, &query); err != nil {
		return err
	}
	return protocol.WriteFrame(stream, h.lookup(query, nonce, time.Now()))
}

func (h *Handler) ServeLookupAudited(stream io.ReadWriter) error {
	nonce, err := protocol.NewRequestID()
	if err != nil {
		return err
	}
	if err := protocol.WriteFrame(stream, protocol.LookupChallenge{Nonce: nonce}); err != nil {
		return err
	}
	var query protocol.LookupRequest
	if err := protocol.ReadFrame(stream, &query); err != nil {
		return err
	}
	response := h.lookup(query, nonce, time.Now())
	var link *protocol.Signed[protocol.AuditLink]
	if response.Result != nil {
		link, err = h.state.AuditLinkForReceipt(response.Result.Receipt)
		if errors.Is(err, sql.ErrNoRows) {
			response = protocol.Response{Error: "stored receipt predates audit links; retrieve an audit export before relying on it"}
		} else if err != nil {
			response = protocol.Response{Error: "audit link unavailable"}
		}
	}
	return protocol.WriteFrame(stream, protocol.AuditedResponse{Response: response, AuditLink: link})
}

func (h *Handler) lookup(query protocol.LookupRequest, nonce string, now time.Time) protocol.Response {
	proposal := query.Proposal.Body
	operator := h.policy.Operators[proposal.Operator]
	digest, err := protocol.Digest(query.Proposal)
	if err != nil {
		return protocol.Response{Error: "invalid receipt query"}
	}
	expected := protocol.Lookup{Version: protocol.Version, Challenge: nonce, Proposal: digest}
	if h.policy.ExpiresAt <= now.Unix() || proposal.Version != protocol.Version ||
		proposal.Realm != h.policy.Realm || proposal.Target != h.policy.Target ||
		query.Proof.Body != expected || query.Proposal.Verify(operator) != nil || query.Proof.Verify(operator) != nil {
		return protocol.Response{Error: "receipt lookup denied"}
	}

	var storedDigest, encoded []byte
	err = h.state.db.QueryRow(`SELECT requests.digest, requests.result
		FROM requests JOIN policy ON policy.epoch=? AND policy.digest=?
		WHERE requests.id=?`, h.epoch, h.digest, proposal.ID).Scan(&storedDigest, &encoded)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !bytes.Equal(storedDigest, digest[:])) {
		return protocol.Response{Error: "no receipt for this proposal"}
	}
	if err != nil {
		return protocol.Response{Error: "receipt lookup unavailable"}
	}
	if len(encoded) == 0 {
		return protocol.Response{Error: "request reserved; result pending or indeterminate"}
	}
	var result protocol.Result
	if err := json.Unmarshal(encoded, &result); err != nil {
		return protocol.Response{Error: "stored receipt unavailable"}
	}
	return protocol.Response{Result: &result}
}
