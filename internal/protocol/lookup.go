package protocol

import "crypto/ed25519"

// Lookup proves possession of the current operator key on this SSH stream.
// The server provides a new challenge for every lookup.
type Lookup struct {
	Version   int      `json:"version"`
	Challenge string   `json:"challenge"`
	Proposal  [32]byte `json:"proposal"`
}

func (Lookup) kind() string { return "lookup" }

func (l Lookup) Sign(key ed25519.PrivateKey) (Signed[Lookup], error) {
	return sign(key, l)
}

type LookupChallenge struct {
	Nonce string `json:"nonce"`
}

type LookupRequest struct {
	Proposal Signed[Proposal] `json:"proposal"`
	Proof    Signed[Lookup]   `json:"proof"`
}
