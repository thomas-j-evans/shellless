package monitor

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// The monitor needs terminal and read-only diagnostic I/O. Process creation,
// networking, signals, and scheduler mutation have no entries in this filter.
func syscallFilter() (*os.File, error) {
	var arch uint32
	switch runtime.GOARCH {
	case "amd64":
		arch = unix.AUDIT_ARCH_X86_64
	case "arm64":
		arch = unix.AUDIT_ARCH_AARCH64
	default:
		return nil, errors.New("monitor seccomp architecture unsupported")
	}
	const (
		load = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		eq   = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		ret  = unix.BPF_RET | unix.BPF_K
		deny = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	)
	code := []unix.SockFilter{
		{Code: load, K: 4}, // seccomp_data.arch
		{Code: eq, Jt: 1, K: arch},
		{Code: ret, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: load, K: 0}, // seccomp_data.nr
	}
	for _, syscall := range []uint32{
		unix.SYS_EXECVE, unix.SYS_EXIT, unix.SYS_EXIT_GROUP,
		unix.SYS_OPENAT, unix.SYS_CLOSE, unix.SYS_READ, unix.SYS_WRITE,
		unix.SYS_READV, unix.SYS_WRITEV, unix.SYS_LSEEK, unix.SYS_PREAD64,
		unix.SYS_FSTAT, unix.SYS_NEWFSTATAT, unix.SYS_STATX, unix.SYS_READLINKAT,
		unix.SYS_GETCWD, unix.SYS_STATFS, unix.SYS_FSTATFS,
		unix.SYS_GETDENTS64, unix.SYS_FACCESSAT, unix.SYS_FACCESSAT2,
		unix.SYS_MMAP, unix.SYS_MPROTECT, unix.SYS_MUNMAP, unix.SYS_MADVISE, unix.SYS_BRK,
		unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_SIGALTSTACK,
		unix.SYS_PPOLL, unix.SYS_PSELECT6, unix.SYS_CLOCK_NANOSLEEP, unix.SYS_CLOCK_GETTIME,
		unix.SYS_NANOSLEEP, unix.SYS_GETTIMEOFDAY, unix.SYS_GETRANDOM, unix.SYS_FUTEX,
		unix.SYS_GETPID, unix.SYS_GETTID, unix.SYS_GETPPID, unix.SYS_GETPGID,
		unix.SYS_GETUID, unix.SYS_GETEUID, unix.SYS_GETGID, unix.SYS_GETEGID,
		unix.SYS_GETPRIORITY, unix.SYS_SCHED_GETAFFINITY, unix.SYS_UNAME, unix.SYS_SYSINFO,
		unix.SYS_FCNTL, unix.SYS_DUP, unix.SYS_DUP3, unix.SYS_PRLIMIT64,
		unix.SYS_SET_TID_ADDRESS, unix.SYS_SET_ROBUST_LIST, unix.SYS_RSEQ,
		unix.SYS_RESTART_SYSCALL,
	} {
		code = append(code, unix.SockFilter{Code: eq, Jf: 1, K: syscall}, unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW})
	}
	if runtime.GOARCH == "amd64" {
		// Legacy x86-64 calls absent from the AArch64 syscall table.
		for _, syscall := range []uint32{4, 6, 21, 89, 158} { // stat, lstat, access, readlink, arch_prctl
			code = append(code, unix.SockFilter{Code: eq, Jf: 1, K: syscall}, unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW})
		}
	}
	code = append(code,
		unix.SockFilter{Code: eq, Jt: 1, K: unix.SYS_IOCTL},
		unix.SockFilter{Code: ret, K: deny},
		unix.SockFilter{Code: load, K: 24}, // ioctl request, low word of args[1] on these little-endian arches
	)
	for _, operation := range []uint32{
		unix.TCGETS, unix.TCSETS, unix.TCSETSW, unix.TCSETSF, unix.TIOCGWINSZ, unix.TIOCGPGRP,
	} {
		code = append(code, unix.SockFilter{Code: eq, Jf: 1, K: operation}, unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW})
	}
	code = append(code, unix.SockFilter{Code: ret, K: deny})

	fd, err := unix.MemfdCreate("shellless-monitor-seccomp", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "shellless-monitor-seccomp")
	if err := binary.Write(file, binary.LittleEndian, code); err != nil {
		file.Close()
		return nil, err
	}
	if _, err := file.Seek(0, 0); err != nil {
		file.Close()
		return nil, err
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS,
		unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// ReadOnlyFilter returns the monitor's sealed filter, which denies process
// creation, networking, signaling and system mutation while allowing display
// and read-only filesystem operations.
func ReadOnlyFilter() (*os.File, error) { return syscallFilter() }
