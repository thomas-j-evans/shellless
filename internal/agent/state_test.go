package agent

import (
	"bytes"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestReservationSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	state, err := OpenState(path, true)
	if err != nil {
		t.Fatal(err)
	}
	const epoch, policy = "00000000000000000001", "first"
	if err := state.bindPolicy("realm", "endpoint", epoch, policy); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var workers sync.WaitGroup
	digest := [32]byte{1}
	for range 16 {
		workers.Go(func() {
			first, _, err := state.reserve("request", digest, epoch, policy)
			if err != nil {
				t.Error(err)
			}
			if first {
				wins.Add(1)
			}
		})
	}
	workers.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected one reservation, got %d", wins.Load())
	}
	if first, _, err := state.reserve("interrupted", digest, epoch, policy); err != nil || !first {
		t.Fatalf("failed to reserve interrupted request: %v", err)
	}
	receipt := []byte("saved result")
	if err := state.finish("request", digest, receipt); err != nil {
		t.Fatal(err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	state, err = OpenState(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	if first, result, err := state.reserve("request", digest, epoch, policy); err != nil || first || !bytes.Equal(result, receipt) {
		t.Fatalf("expected stored receipt, got first=%v result=%q err=%v", first, result, err)
	}
	if first, result, err := state.reserve("interrupted", digest, epoch, policy); err != nil || first || result != nil {
		t.Fatalf("expected indeterminate reservation, got first=%v result=%q err=%v", first, result, err)
	}
	if first, _, err := state.reserve("request", [32]byte{2}, epoch, policy); err == nil || first {
		t.Fatal("reused ID accepted for a different proposal")
	}
	if err := state.bindPolicy("realm", "endpoint", "00000000000000000002", "second"); err != nil {
		t.Fatal(err)
	}
	if err := state.bindPolicy("realm", "endpoint", epoch, policy); err == nil {
		t.Fatal("obsolete policy was accepted")
	}
	if first, _, err := state.reserve("new", digest, epoch, policy); err == nil || first {
		t.Fatal("obsolete policy reserved a new execution")
	}
}
