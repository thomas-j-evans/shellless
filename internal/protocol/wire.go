package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

type Response struct {
	Error  string  `json:"error,omitempty"`
	Result *Result `json:"result,omitempty"`
}

// AuditedResponse is sent on the current audited submission subsystem. It
// combines the current response with a separately signed link; the pre-v1
// wire representation may change together with its client and agent.
type AuditedResponse struct {
	Response  Response           `json:"response"`
	AuditLink *Signed[AuditLink] `json:"audit_link,omitempty"`
}

type Result struct {
	Receipt Signed[Receipt] `json:"receipt"`
	Stdout  []byte          `json:"stdout"`
	Stderr  []byte          `json:"stderr"`
}

const maxFrame = 64 << 10

func ReadFrame(r io.Reader, target any) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > maxFrame {
		return errors.New("invalid frame length")
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	canonical, err := json.Marshal(target)
	if err != nil {
		return err
	}
	if !bytes.Equal(data, canonical) {
		return errors.New("frame is not in canonical form")
	}
	return nil
}

func WriteFrame(w io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(data) > maxFrame {
		return errors.New("frame exceeds size limit")
	}
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(data)), uint32(len(data)))
	frame = append(frame, data...)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

const MonitorOutputLimit = 8 << 20

type MonitorRequest struct {
	Submission Submission `json:"submission"`
	Rows       uint16     `json:"rows"`
	Cols       uint16     `json:"cols"`
}

type MonitorInput struct {
	Data []byte `json:"data,omitempty"`
	Rows uint16 `json:"rows,omitempty"`
	Cols uint16 `json:"cols,omitempty"`
}

type MonitorEvent struct {
	Data    []byte           `json:"data,omitempty"`
	Error   string           `json:"error,omitempty"`
	Receipt *Signed[Receipt] `json:"receipt,omitempty"`
	Stored  bool             `json:"stored,omitempty"`
}

type AuditedMonitorEvent struct {
	Data      []byte             `json:"data,omitempty"`
	Error     string             `json:"error,omitempty"`
	Receipt   *Signed[Receipt]   `json:"receipt,omitempty"`
	AuditLink *Signed[AuditLink] `json:"audit_link,omitempty"`
	Stored    bool               `json:"stored,omitempty"`
}
