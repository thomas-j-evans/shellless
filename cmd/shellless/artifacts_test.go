package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thomas-j-evans/shellless/internal/authorization"
	"github.com/thomas-j-evans/shellless/internal/protocol"
	"golang.org/x/crypto/ssh"
)

func TestProposeAndInspectPolicyCommandOverrides(t *testing.T) {
	newKey := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		t.Helper()
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return public, private
	}
	authorityPublic, authorityPrivate := newKey()
	operatorPublic, operatorPrivate := newKey()
	approverPublic, _ := newKey()
	otherApproverPublic, _ := newKey()
	policy := authorization.Policy{
		Realm: "lab", Target: "host", Epoch: 1, ExpiresAt: time.Now().Add(time.Hour).Unix(),
		Operators: map[string]ed25519.PublicKey{"alice": operatorPublic},
		Approvers: map[string]ed25519.PublicKey{"bob": approverPublic, "carol": otherApproverPublic},
		Operations: map[string]authorization.Operation{"grep-os-release": {
			Operators: []string{"alice"}, Approvers: []string{"bob", "carol"}, Quorum: 2,
			Arguments:           []string{"^PRETTY_NAME=", "/usr/lib/os-release"},
			ArgumentOverrides:   [][]string{{"^ID=", "/usr/lib/os-release"}},
			ExecutableOverrides: []string{"/usr/bin/cat"},
			Executable:          "/usr/bin/grep", RuntimeProfile: "readonly-command",
			TimeoutSeconds: 5, OutputLimitBytes: 2048, ReadOnlyPaths: []string{"/usr/lib/os-release"},
			ApprovalOverride: true,
		}},
	}
	signedPolicy, err := authorization.SignPolicy(policy, authorityPrivate)
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	policyPath := filepath.Join(work, "policy.json")
	writeJSON := func(path string, value any) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeJSON(policyPath, signedPolicy)
	authorityPath := filepath.Join(work, "policy-authority.pub")
	writePublicKey(t, authorityPath, authorityPublic)
	operatorPath := filepath.Join(work, "operator")
	writePrivateKey(t, operatorPath, operatorPrivate)

	proposalOutput, err := captureStdout(t, func() error {
		return propose([]string{
			"-executable", "/usr/bin/cat",
			"-arguments-json", `["^ID=", "/usr/lib/os-release"]`,
			"-policy", policyPath, "-policy-authority-key", authorityPath,
			"-key", operatorPath, "-operator", "alice", "grep-os-release",
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	var proposal protocol.Signed[protocol.Proposal]
	if err := json.Unmarshal([]byte(proposalOutput), &proposal); err != nil {
		t.Fatal(err)
	}
	if got := proposal.Body.Arguments; len(got) != 2 || got[0] != "^ID=" || got[1] != "/usr/lib/os-release" {
		t.Fatalf("proposal arguments = %q, want declared alternate vector", got)
	}
	if proposal.Body.Executable != "/usr/bin/cat" {
		t.Fatalf("proposal executable = %q, want approved override", proposal.Body.Executable)
	}
	proposalPath := filepath.Join(work, "proposal.json")
	writeJSON(proposalPath, proposal)
	inspection, err := captureStdout(t, func() error {
		return inspect([]string{"-policy", policyPath, "-policy-authority-key", authorityPath, proposalPath})
	})
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		EffectiveExecutable    string `json:"effective_executable"`
		UsesOverride           bool   `json:"uses_argument_override"`
		UsesExecutableOverride bool   `json:"uses_executable_override"`
	}
	if err := json.Unmarshal([]byte(inspection), &result); err != nil {
		t.Fatal(err)
	}
	if result.EffectiveExecutable != "/usr/bin/cat" || !result.UsesOverride || !result.UsesExecutableOverride {
		t.Fatal("inspection did not identify the approved command overrides")
	}
	if _, err := captureStdout(t, func() error {
		return propose([]string{
			"-arguments-json", `["--unlisted"]`,
			"-policy", policyPath, "-policy-authority-key", authorityPath,
			"-key", operatorPath, "-operator", "alice", "grep-os-release",
		})
	}); err == nil {
		t.Fatal("proposal with an unlisted argument vector was accepted")
	}
	if _, err := captureStdout(t, func() error {
		return propose([]string{
			"-executable", "/usr/bin/systemctl",
			"-policy", policyPath, "-policy-authority-key", authorityPath,
			"-key", operatorPath, "-operator", "alice", "grep-os-release",
		})
	}); err == nil {
		t.Fatal("proposal with an unlisted executable override was accepted")
	}
}

func writePrivateKey(t *testing.T, path string, private ed25519.PrivateKey) {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(private, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
}

func writePublicKey(t *testing.T, path string, public ed25519.PublicKey) {
	t.Helper()
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(key), 0600); err != nil {
		t.Fatal(err)
	}
}

func captureStdout(t *testing.T, call func() error) (string, error) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	os.Stdout = writer
	callErr := call()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = original
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	return string(output), callErr
}
