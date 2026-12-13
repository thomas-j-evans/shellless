//go:build linux

// Package execution runs policy-defined, explicitly invoked read-only commands.
package execution

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/thomas-j-evans/shellless/internal/authorization"
	"github.com/thomas-j-evans/shellless/internal/monitor"
)

const maxOutput = 16 << 10

type Result struct {
	Stdout []byte
	Stderr []byte
	Code   int
	State  string
}

// RunReadonly invokes the policy's exact executable and argument vector inside
// a networkless, read-only bubblewrap filesystem. It never invokes a shell.
func RunReadonly(parent context.Context, operation authorization.Operation) Result {
	result := Result{State: "failed", Code: 1}
	if operation.RuntimeProfile != "readonly-command" || operation.Executable == "" ||
		operation.TimeoutSeconds < 1 || operation.TimeoutSeconds > 300 ||
		operation.OutputLimitBytes < 1 || operation.OutputLimitBytes > maxOutput {
		result.Stderr = []byte("invalid read-only command profile\n")
		return result
	}
	if _, err := os.Stat("/usr/bin/bwrap"); err != nil {
		result.Stderr = []byte("bubblewrap is unavailable\n")
		return result
	}
	paths, err := canonicalPaths(operation.ReadOnlyPaths)
	if err != nil {
		result.Stderr = []byte("invalid read-only path policy\n")
		return result
	}
	if err := canonicalExecutable(operation.Executable); err != nil {
		result.Stderr = []byte("invalid policy executable\n")
		return result
	}
	filter, err := monitor.ReadOnlyFilter()
	if err != nil {
		result.Stderr = []byte("could not establish command syscall restrictions\n")
		return result
	}
	defer filter.Close()
	ctx, cancel := context.WithTimeout(parent, timeLimit(operation.TimeoutSeconds))
	defer cancel()
	args := []string{
		"--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--as-pid-1", "--cap-drop", "ALL",
		"--clearenv", "--ro-bind", "/usr", "/usr",
		"--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
		"--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
	}
	dirs := map[string]bool{}
	executableInUsr := within(operation.Executable, "/usr")
	executableMounted := executableInUsr
	for _, path := range paths {
		if within(operation.Executable, path) {
			executableMounted = true
		}
	}
	if !executableMounted {
		for dir := filepath.Dir(operation.Executable); dir != "/"; dir = filepath.Dir(dir) {
			dirs[dir] = true
		}
	}
	for _, path := range paths {
		for dir := filepath.Dir(path); dir != "/"; dir = filepath.Dir(dir) {
			dirs[dir] = true
		}
	}
	orderedDirs := make([]string, 0, len(dirs))
	for dir := range dirs {
		orderedDirs = append(orderedDirs, dir)
	}
	sort.Slice(orderedDirs, func(i, j int) bool {
		if strings.Count(orderedDirs[i], string(filepath.Separator)) == strings.Count(orderedDirs[j], string(filepath.Separator)) {
			return orderedDirs[i] < orderedDirs[j]
		}
		return strings.Count(orderedDirs[i], string(filepath.Separator)) < strings.Count(orderedDirs[j], string(filepath.Separator))
	})
	for _, dir := range orderedDirs {
		args = append(args, "--dir", dir)
	}
	if !executableMounted {
		args = append(args, "--ro-bind", operation.Executable, operation.Executable)
	}
	for _, path := range paths {
		args = append(args, "--ro-bind", path, path)
	}
	args = append(args, "--remount-ro", "/", "--seccomp", "3", "--", operation.Executable)
	args = append(args, operation.Arguments...)
	command := exec.CommandContext(ctx, "/usr/bin/bwrap", args...)
	command.Env = []string{}
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	command.ExtraFiles = []*os.File{filter}
	stdout, stderr := &boundedBuffer{limit: operation.OutputLimitBytes}, &boundedBuffer{limit: operation.OutputLimitBytes}
	command.Stdout, command.Stderr = stdout, stderr
	err = command.Run()
	result.Stdout, result.Stderr = stdout.Bytes(), stderr.Bytes()
	if errors.Is(stdout.err, errOutputLimit) || errors.Is(stderr.err, errOutputLimit) {
		result.State = "output-limit"
		return result
	}
	if ctx.Err() != nil {
		result.State = "timed-out"
		return result
	}
	if err == nil {
		result.Code, result.State = 0, "completed"
		return result
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		result.Code = exit.ExitCode()
		return result
	}
	result.Stderr = []byte(fmt.Sprintf("command could not start: %s\n", err))
	return result
}

func timeLimit(seconds int) time.Duration { return time.Duration(seconds) * time.Second }

func canonicalPaths(input []string) ([]string, error) {
	paths := make([]string, 0, len(input))
	for _, path := range input {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" ||
			reserved(path, "/proc") || reserved(path, "/sys") || reserved(path, "/dev") ||
			reserved(path, "/run") || reserved(path, "/tmp") ||
			overlaps(path, "/etc/shellless") || overlaps(path, "/var/lib/shellless") {
			return nil, errors.New("path is outside the read-only policy boundary")
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil || resolved != path {
			return nil, errors.New("read-only path must exist without symlink traversal")
		}
		paths = append(paths, path)
	}
	return paths, nil
}

func canonicalExecutable(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" ||
		reserved(path, "/proc") || reserved(path, "/sys") || reserved(path, "/dev") ||
		reserved(path, "/run") || reserved(path, "/tmp") ||
		overlaps(path, "/etc/shellless") || overlaps(path, "/var/lib/shellless") {
		return errors.New("executable path is outside the runtime boundary")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return errors.New("executable must exist without symlink traversal")
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return errors.New("executable is not a regular executable file")
	}
	return nil
}

func within(path, parent string) bool {
	rel, err := filepath.Rel(parent, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func overlaps(path, boundary string) bool {
	return reserved(path, boundary) || reserved(boundary, path)
}

func reserved(path, boundary string) bool {
	rel, err := filepath.Rel(boundary, path)
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
}

var errOutputLimit = errors.New("command output limit exceeded")

type boundedBuffer struct {
	bytes.Buffer
	limit int
	err   error
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		remaining := b.limit - b.Len()
		if remaining > 0 {
			_, _ = b.Buffer.Write(p[:remaining])
		}
		b.err = errOutputLimit
		return remaining, errOutputLimit
	}
	return b.Buffer.Write(p)
}
