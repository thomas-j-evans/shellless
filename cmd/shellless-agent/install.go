package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/thomas-j-evans/shellless/internal/agent"
	"github.com/thomas-j-evans/shellless/internal/localfiles"
)

const userServiceUnit = `[Unit]
Description=Shellless endpoint agent (user service)
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
UMask=0077
EnvironmentFile=%h/.config/shellless/agent.env
ExecStart=%h/.local/lib/shellless/shellless-agent -listen ${SHELLLESS_LISTEN} -transport ${SHELLLESS_TRANSPORT} -tailcat-address-file %h/.local/share/shellless/tailcat-address -enable-enrollment=${SHELLLESS_ENROLLMENT} -enrollment-listen ${SHELLLESS_ENROLLMENT_LISTEN} -enrollment-info-file %h/.local/share/shellless/enrollment-info -host-key %h/.local/share/shellless/identity/host-key -receipt-key %h/.local/share/shellless/identity/receipt-key -policy %h/.config/shellless/policy.json -policy-authority-key %h/.config/shellless/policy-authority.pub -state %h/.local/share/shellless/state.db
Restart=on-failure
KillMode=control-group
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
ReadWritePaths=%h/.config/shellless %h/.local/share/shellless

[Install]
WantedBy=default.target
`

type userInstallOptions struct {
	policy           string
	authority        string
	transport        string
	listen           string
	enrollmentListen string
}

func installUserService(args []string) error {
	if runtime.GOOS != "linux" {
		return errors.New("user-service installation is supported on Linux only")
	}
	options, err := parseUserInstallOptions(args)
	if err != nil {
		return err
	}
	if options.transport != "tcp" && options.transport != "tailcat" {
		return errors.New("transport must be tcp or tailcat")
	}
	sshPort, err := validateListenAddress(options.listen)
	if err != nil {
		return fmt.Errorf("invalid SSH listen address: %w", err)
	}
	enrollmentPort, err := validateListenAddress(options.enrollmentListen)
	if err != nil {
		return fmt.Errorf("invalid enrollment listen address: %w", err)
	}
	if sshPort == enrollmentPort {
		return errors.New("SSH and enrollment listeners must use distinct ports")
	}
	if os.Geteuid() == 0 {
		return errors.New("run install as the regular user who will own the agent service, not as root")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemctl is required for user-service installation")
	}
	if err := runUserSystemctl("show-environment"); err != nil {
		return fmt.Errorf("the systemd user manager is unavailable: %w", err)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	configDir := filepath.Join(home, ".config", "shellless")
	dataDir := filepath.Join(home, ".local", "share", "shellless")
	binaryDir := filepath.Join(home, ".local", "lib", "shellless")
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	for _, path := range []string{
		configDir,
		dataDir,
		binaryDir,
		filepath.Join(unitDir, "shellless-agent.service"),
	} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("Shellless install path already exists; refusing to overwrite %s", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	stage, err := os.MkdirTemp(home, ".shellless-install-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	stageConfig := filepath.Join(stage, "config")
	stageData := filepath.Join(stage, "data")
	stageBin := filepath.Join(stage, "bin")
	for _, path := range []string{stageConfig, stageData, stageBin} {
		if err := os.Mkdir(path, 0700); err != nil {
			return err
		}
	}

	installedBinary := filepath.Join(stageBin, "shellless-agent")
	binaryDigest, err := copyRunningExecutable(installedBinary)
	if err != nil {
		return fmt.Errorf("copy the running executable: %w", err)
	}
	if err := initializeKeys(filepath.Join(stageData, "identity")); err != nil {
		return err
	}
	if err := copyPrivateFile(options.policy, filepath.Join(stageConfig, "policy.json")); err != nil {
		return fmt.Errorf("copy signed policy: %w", err)
	}
	if err := copyPrivateFile(options.authority, filepath.Join(stageConfig, "policy-authority.pub")); err != nil {
		return fmt.Errorf("copy policy authority key: %w", err)
	}
	if err := initializeInstalledState(filepath.Join(stageConfig, "policy.json"),
		filepath.Join(stageConfig, "policy-authority.pub"),
		filepath.Join(stageData, "identity", "receipt-key"),
		filepath.Join(stageData, "state.db")); err != nil {
		return fmt.Errorf("initialize endpoint state: %w", err)
	}
	env := fmt.Sprintf("SHELLLESS_TRANSPORT=%s\nSHELLLESS_LISTEN=%s\nSHELLLESS_ENROLLMENT_LISTEN=%s\nSHELLLESS_ENROLLMENT=true\n",
		options.transport, options.listen, options.enrollmentListen)
	if err := writePrivateFile(filepath.Join(stageConfig, "agent.env"), []byte(env)); err != nil {
		return err
	}
	if err := writePrivateFile(filepath.Join(stage, "shellless-agent.service"), []byte(userServiceUnit)); err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(configDir), 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dataDir), 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(binaryDir), 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(unitDir, 0700); err != nil {
		return err
	}
	for _, move := range [][2]string{
		{stageConfig, configDir},
		{stageData, dataDir},
		{stageBin, binaryDir},
		{filepath.Join(stage, "shellless-agent.service"), filepath.Join(unitDir, "shellless-agent.service")},
	} {
		if err := os.Rename(move[0], move[1]); err != nil {
			return fmt.Errorf("install %s: %w", move[1], err)
		}
	}

	if err := runUserSystemctl("daemon-reload"); err != nil {
		return fmt.Errorf("reload the user systemd manager: %w", err)
	}
	if err := runUserSystemctl("enable", "--now", "shellless-agent.service"); err != nil {
		return fmt.Errorf("installation files are in place, but the service did not start: %w", err)
	}

	fmt.Println("Shellless agent installed and started as a systemd user service.")
	fmt.Printf("Installed executable SHA-256: %s\n", binaryDigest)
	fmt.Printf("Invitation file: %s\n", filepath.Join(dataDir, "enrollment-info"))
	if options.transport == "tailcat" {
		fmt.Printf("Tailcat route file: %s\n", filepath.Join(dataDir, "tailcat-address"))
	}
	fmt.Println("Deliver the invitation and route (if using Tailcat) over a separate authenticated channel.")
	fmt.Printf("After pairing, set SHELLLESS_ENROLLMENT=false in %s/agent.env and restart the service.\n", configDir)
	return nil
}

func parseUserInstallOptions(args []string) (userInstallOptions, error) {
	var options userInstallOptions
	interactive := len(args) == 0
	flags := flag.NewFlagSet("install", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.StringVar(&options.policy, "policy", "", "signed endpoint policy file")
	flags.StringVar(&options.authority, "policy-authority-key", "", "trusted policy authority public key file")
	flags.StringVar(&options.transport, "transport", "", "agent transport: tailcat or tcp (defaults to tailcat)")
	flags.StringVar(&options.listen, "listen", "", "SSH listener address (default 127.0.0.1:2222)")
	flags.StringVar(&options.enrollmentListen, "enrollment-listen", "", "enrollment listener address (default 127.0.0.1:2223)")
	if err := flags.Parse(args); err != nil {
		return options, err
	}
	if flags.NArg() != 0 {
		return options, errors.New("install does not accept positional arguments")
	}

	reader := bufio.NewReader(os.Stdin)
	if options.policy == "" {
		options.policy = promptInstallPath(reader, "Signed endpoint policy", "policy.json")
	}
	if options.authority == "" {
		options.authority = promptInstallPath(reader, "Policy authority public key", "policy-authority.pub")
	}
	if options.transport == "" {
		options.transport = "tailcat"
		if interactive {
			options.transport = promptInstallValue(reader, "Transport (tailcat or tcp)", options.transport)
		}
	}
	if options.listen == "" {
		options.listen = "127.0.0.1:2222"
		if interactive {
			options.listen = promptInstallValue(reader, "SSH listen address (loopback is local only)", options.listen)
		}
	}
	if options.enrollmentListen == "" {
		options.enrollmentListen = "127.0.0.1:2223"
		if interactive {
			options.enrollmentListen = promptInstallValue(reader, "Enrollment listen address (loopback is local only)", options.enrollmentListen)
		}
	}
	options.policy = strings.Trim(options.policy, "\"'")
	options.authority = strings.Trim(options.authority, "\"'")
	if _, err := os.Stat(options.policy); err != nil {
		return options, fmt.Errorf("read signed endpoint policy: %w", err)
	}
	if _, err := os.Stat(options.authority); err != nil {
		return options, fmt.Errorf("read policy authority public key: %w", err)
	}
	return options, nil
}

func promptInstallPath(reader *bufio.Reader, label, defaultPath string) string {
	if _, err := os.Stat(defaultPath); err == nil {
		return defaultPath
	}
	return promptInstallValue(reader, label+" path", "")
}

func promptInstallValue(reader *bufio.Reader, label, defaultValue string) string {
	if defaultValue != "" {
		fmt.Printf("%s [%s]: ", label, defaultValue)
	} else {
		fmt.Printf("%s: ", label)
	}
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return ""
	}
	value := strings.TrimSpace(line)
	if value == "" {
		return defaultValue
	}
	return value
}

func validateListenAddress(address string) (uint16, error) {
	if strings.ContainsAny(address, " \t\r\n\"'#$") {
		return 0, errors.New("address contains unsupported characters")
	}
	if _, _, err := net.SplitHostPort(address); err != nil {
		return 0, err
	}
	_, portText, _ := net.SplitHostPort(address)
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port < 1024 {
		return 0, errors.New("user-service ports must be between 1024 and 65535")
	}
	return uint16(port), nil
}

func copyRunningExecutable(destination string) (string, error) {
	source, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer source.Close()
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(output, hash), source)
	syncErr := output.Sync()
	closeErr := output.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if syncErr != nil {
		return "", syncErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func runningFromUserInstallPath() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	running, err := os.Stat("/proc/self/exe")
	if err != nil {
		return false
	}
	installed, err := os.Stat(filepath.Join(home, ".local", "lib", "shellless", "shellless-agent"))
	return err == nil && os.SameFile(running, installed)
}

func copyPrivateFile(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	syncErr := output.Sync()
	closeErr := output.Close()
	if copyErr != nil {
		return copyErr
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func writePrivateFile(destination string, data []byte) error {
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

func initializeInstalledState(policyPath, authorityPath, receiptKeyPath, statePath string) error {
	policy, authority, err := localfiles.LoadSignedPolicyWithAuthority(policyPath, authorityPath)
	if err != nil {
		return err
	}
	receiptKey, err := localfiles.SigningKey(receiptKeyPath)
	if err != nil {
		return err
	}
	state, err := agent.OpenState(statePath, true)
	if err != nil {
		return err
	}
	_, handlerErr := agent.NewHandler(state, policy, authority, receiptKey)
	closeErr := state.Close()
	if handlerErr != nil {
		return handlerErr
	}
	return closeErr
}

func runUserSystemctl(args ...string) error {
	commandArgs := append([]string{"--user"}, args...)
	command := exec.Command("systemctl", commandArgs...)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}
