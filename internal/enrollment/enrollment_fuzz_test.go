package enrollment

import (
	"bytes"
	"encoding/json"
	"testing"
)

func FuzzParseInvitation(f *testing.F) {
	valid := Invitation{EndpointID: "fuzz-endpoint", Secret: [32]byte{1}}
	token, err := valid.String()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(token)
	f.Add(token + "\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, token string) {
		invitation, err := ParseInvitation(token)
		if err != nil {
			return
		}
		encoded, err := invitation.String()
		if err != nil {
			t.Fatalf("parsed invitation cannot be encoded: %v", err)
		}
		if encoded != token {
			t.Fatalf("parser accepted non-canonical token %q; canonical form is %q", token, encoded)
		}
	})
}

func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0, 0, 0, 1, 'x'})
	f.Add([]byte{0, 1, 0, 1})
	f.Fuzz(func(t *testing.T, input []byte) {
		frame, err := readFrame(bytes.NewReader(input))
		if err == nil && (len(frame) == 0 || len(frame) > maxFrame) {
			t.Fatalf("readFrame returned invalid successful frame length %d", len(frame))
		}
	})
}

func FuzzDecodeCanonicalPayload(f *testing.F) {
	seed, err := json.Marshal(enrollmentResponse{Version: version, EndpointID: "fuzz-endpoint"})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{"version":1,"endpoint_id":"fuzz-endpoint","unknown":true}`))
	f.Add([]byte(`{"version":1} {}`))
	f.Fuzz(func(t *testing.T, input []byte) {
		var response enrollmentResponse
		_ = decodeCanonical(input, &response)
	})
}
