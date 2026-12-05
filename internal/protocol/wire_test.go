package protocol

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestReadFrameRejectsAmbiguousAndOversizedInput(t *testing.T) {
	for _, raw := range []string{
		`{"error":"first","error":"second"}`,
		`{"unknown":1}`,
		`{"error":"first"}{"error":"second"}`,
		` {"error":"space"}`,
		`null`,
	} {
		header := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
		data := append(header, raw...)
		var response Response
		if err := ReadFrame(bytes.NewReader(data), &response); err == nil {
			t.Errorf("ambiguous input accepted: %s", raw)
		}
	}
	header := binary.BigEndian.AppendUint32(nil, maxFrame+1)
	var response Response
	if err := ReadFrame(bytes.NewReader(header), &response); err == nil {
		t.Fatal("oversized frame accepted")
	}
}

func TestResponseFrameRoundTrip(t *testing.T) {
	var encoded bytes.Buffer
	if err := WriteFrame(&encoded, Response{Error: "denied"}); err != nil {
		t.Fatal(err)
	}
	var response Response
	if err := ReadFrame(&encoded, &response); err != nil {
		t.Fatal(err)
	}
	if response.Error != "denied" {
		t.Fatalf("response mismatch: %+v", response)
	}
}
