// Package monitor launches a fixed read-only interactive monitor on Linux.
package monitor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
)

// Session owns the monitor's terminal and launcher. The caller bounds the
// lifetime with its context and reaps the launcher using Wait.
type Session struct {
	Terminal *os.File
	command  *exec.Cmd
}

func Start(ctx context.Context, rows, cols uint16) (*Session, error) {
	if rows == 0 || cols == 0 || rows > 512 || cols > 512 {
		return nil, errors.New("invalid terminal size")
	}
	filter, err := syscallFilter()
	if err != nil {
		return nil, err
	}
	defer filter.Close()
	command := sandbox(ctx, filter, "/usr/bin/htop", "--readonly", "--no-mouse")
	terminal, err := pty.StartWithSize(command, &pty.Winsize{Rows: rows, Cols: cols})
	if err != nil {
		return nil, err
	}
	return &Session{Terminal: terminal, command: command}, nil
}

func (s *Session) Resize(rows, cols uint16) error {
	if rows == 0 || cols == 0 || rows > 512 || cols > 512 {
		return errors.New("invalid terminal size")
	}
	return pty.Setsize(s.Terminal, &pty.Winsize{Rows: rows, Cols: cols})
}

func (s *Session) Wait() error { return s.command.Wait() }

func sandbox(ctx context.Context, filter *os.File, executable string, args ...string) *exec.Cmd {
	command := exec.CommandContext(ctx, "/usr/bin/bwrap",
		"--unshare-all", "--unshare-user", "--disable-userns",
		"--die-with-parent", "--as-pid-1", "--cap-drop", "ALL",
		"--clearenv", "--setenv", "TERM", "xterm-256color", "--setenv", "HOME", "/tmp",
		"--ro-bind", "/usr/lib", "/usr/lib",
		"--ro-bind-try", "/usr/lib64", "/usr/lib64",
		"--ro-bind", "/usr/share/terminfo", "/usr/share/terminfo",
		"--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
		"--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
		"--ro-bind", "/proc/stat", "/proc/stat",
		"--ro-bind", "/proc/meminfo", "/proc/meminfo",
		"--ro-bind", "/proc/uptime", "/proc/uptime",
		"--ro-bind", "/proc/loadavg", "/proc/loadavg",
		"--ro-bind", executable, "/monitor",
		"--seccomp", "3", "--remount-ro", "/", "--", "/monitor",
	)
	command.Args = append(command.Args, args...)
	command.Env = []string{}
	command.ExtraFiles = []*os.File{filter}
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return command
}
