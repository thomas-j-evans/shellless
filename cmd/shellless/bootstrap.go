package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	"github.com/thomas-j-evans/shellless/internal/localfiles"
)

const bootstrapBundleLimit = 512 << 20

type bootstrapMedia struct {
	Format       int    `json:"format"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
}

func bootstrap(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: shellless bootstrap {prepare|install|ssh} [options]")
	}
	switch args[0] {
	case "prepare":
		return prepareBootstrapMedia(args[1:])
	case "install":
		return installBootstrapMedia(args[1:])
	case "ssh":
		return bootstrapOverSSH(args[1:])
	default:
		return errors.New("usage: shellless bootstrap {prepare|install|ssh} [options]")
	}
}

func prepareBootstrapMedia(args []string) error {
	flags := flag.NewFlagSet("bootstrap prepare", flag.ContinueOnError)
	releaseDir := flags.String("release", "", "verified release artifact directory for one architecture")
	releaseSigners := flags.String("release-signers", "", "independently trusted release allowed-signers file")
	version := flags.String("version", "", "expected signed release version")
	arch := flags.String("arch", runtime.GOARCH, "target Linux architecture: amd64 or arm64")
	policyPath := flags.String("policy", "", "signed endpoint policy JSON")
	authorityPath := flags.String("policy-authority-key", "", "trusted policy authority public key")
	output := flags.String("output", "shellless-bootstrap.tar.gz", "new bundle path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *releaseDir == "" || *releaseSigners == "" || *version == "" ||
		*policyPath == "" || *authorityPath == "" || *output == "" {
		return errors.New("usage: shellless bootstrap prepare -release DIR -release-signers FILE -version VERSION [-arch amd64|arm64] -policy FILE -policy-authority-key FILE [-output FILE]")
	}
	media, err := newBootstrapMedia(*version, *arch)
	if err != nil {
		return err
	}
	if err := verifyReleaseDirectory(*releaseDir, *releaseSigners, media.Version, media.Architecture); err != nil {
		return fmt.Errorf("verify release: %w", err)
	}
	if _, _, err := localfiles.LoadSignedPolicyWithAuthority(*policyPath, *authorityPath); err != nil {
		return fmt.Errorf("verify endpoint policy: %w", err)
	}
	return writeBootstrapBundle(*output, media, *releaseDir, *releaseSigners, *policyPath, *authorityPath)
}

func newBootstrapMedia(version, arch string) (bootstrapMedia, error) {
	if !strings.HasPrefix(version, "v") || len(version) < 2 || strings.ContainsAny(version, "/\\ \t\r\n") {
		return bootstrapMedia{}, errors.New("version must be a safe release version beginning with v")
	}
	if arch != "amd64" && arch != "arm64" {
		return bootstrapMedia{}, errors.New("architecture must be amd64 or arm64")
	}
	return bootstrapMedia{Format: 1, Version: version, Architecture: arch}, nil
}

type bootstrapInstallOptions struct {
	transport        string
	listen           string
	enrollmentListen string
}

func parseBootstrapInstallOptions(flags *flag.FlagSet) bootstrapInstallOptions {
	options := bootstrapInstallOptions{}
	flags.StringVar(&options.transport, "transport", "tailcat", "agent transport: tailcat or tcp")
	flags.StringVar(&options.listen, "listen", "127.0.0.1:2222", "SSH listener address")
	flags.StringVar(&options.enrollmentListen, "enrollment-listen", "127.0.0.1:2223", "one-time enrollment listener address")
	return options
}

func (options bootstrapInstallOptions) validate() error {
	if options.transport != "tailcat" && options.transport != "tcp" {
		return errors.New("transport must be tailcat or tcp")
	}
	sshPort, err := validateBootstrapListen(options.listen)
	if err != nil {
		return fmt.Errorf("invalid SSH listen address: %w", err)
	}
	enrollmentPort, err := validateBootstrapListen(options.enrollmentListen)
	if err != nil {
		return fmt.Errorf("invalid enrollment listen address: %w", err)
	}
	if sshPort == enrollmentPort {
		return errors.New("SSH and enrollment listeners must use distinct ports")
	}
	return nil
}

func validateBootstrapListen(address string) (uint16, error) {
	if strings.ContainsAny(address, " \t\r\n\"'#$") {
		return 0, errors.New("address contains unsupported characters")
	}
	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		return 0, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port < 1024 {
		return 0, errors.New("user-service ports must be between 1024 and 65535")
	}
	return uint16(port), nil
}

func releaseFiles(arch string) []string {
	return []string{
		"manifest.txt", "manifest.txt.sig",
		"shellless-linux-" + arch, "shellless-linux-" + arch + ".sig",
		"shellless-agent-linux-" + arch, "shellless-agent-linux-" + arch + ".sig",
		"notices-linux-" + arch + ".tar.gz",
	}
}

func verifyReleaseDirectory(releaseDir, signers, version, arch string) error {
	releaseDir, err := filepath.Abs(releaseDir)
	if err != nil {
		return err
	}
	signers, err = filepath.Abs(signers)
	if err != nil {
		return err
	}
	manifest, err := os.ReadFile(filepath.Join(releaseDir, "manifest.txt"))
	if err != nil {
		return err
	}
	var expected strings.Builder
	fmt.Fprintf(&expected, "shellless %s linux/%s\n", version, arch)
	for _, name := range releaseFiles(arch)[2:] {
		if strings.HasSuffix(name, ".sig") {
			continue
		}
		data, err := readRegularFile(filepath.Join(releaseDir, name), bootstrapBundleLimit)
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		digest := sha256.Sum256(data)
		fmt.Fprintf(&expected, "%s  %s\n", hex.EncodeToString(digest[:]), name)
	}
	if string(manifest) != expected.String() {
		return errors.New("signed manifest does not match the selected version, architecture, or artifact hashes")
	}
	if err := verifySSHSignature(signers, "manifest.txt.sig", "shellless-manifest", manifest, releaseDir); err != nil {
		return fmt.Errorf("manifest signature: %w", err)
	}
	for _, name := range []string{"shellless-linux-" + arch, "shellless-agent-linux-" + arch} {
		data, err := os.ReadFile(filepath.Join(releaseDir, name))
		if err != nil {
			return err
		}
		if err := verifySSHSignature(signers, name+".sig", "shellless-release", data, releaseDir); err != nil {
			return fmt.Errorf("%s signature: %w", name, err)
		}
	}
	return nil
}

func verifySSHSignature(signers, signature, namespace string, data []byte, directory string) error {
	signers, err := filepath.Abs(signers)
	if err != nil {
		return err
	}
	command := exec.Command("ssh-keygen", "-Y", "verify", "-f", signers, "-I", "shellless-release",
		"-n", namespace, "-s", signature)
	command.Dir = directory
	command.Stdin = bytes.NewReader(data)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ssh-keygen: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func writeBootstrapBundle(output string, media bootstrapMedia, releaseDir, signers, policy, authority string) error {
	metadata, err := json.MarshalIndent(media, "", "  ")
	if err != nil {
		return err
	}
	files := []struct {
		name string
		path string
		mode int64
	}{
		{name: "bootstrap.json", mode: 0600},
		{name: "allowed_signers", path: signers, mode: 0600},
		{name: "policy.json", path: policy, mode: 0600},
		{name: "policy-authority.pub", path: authority, mode: 0600},
	}
	for _, name := range releaseFiles(media.Architecture) {
		mode := int64(0600)
		if name == "shellless-linux-"+media.Architecture || name == "shellless-agent-linux-"+media.Architecture {
			mode = 0700
		}
		files = append(files, struct {
			name string
			path string
			mode int64
		}{name: "release/" + name, path: filepath.Join(releaseDir, name), mode: mode})
	}
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	good := false
	defer func() {
		file.Close()
		if !good {
			os.Remove(output)
		}
	}()
	compressed := gzip.NewWriter(file)
	archive := tar.NewWriter(compressed)
	for _, item := range files {
		var data []byte
		if item.name == "bootstrap.json" {
			data = append(metadata, '\n')
		} else {
			data, err = readRegularFile(item.path, bootstrapBundleLimit)
			if err != nil {
				return fmt.Errorf("read %s: %w", item.path, err)
			}
		}
		header := &tar.Header{Name: item.name, Mode: item.mode, Size: int64(len(data)), Typeflag: tar.TypeReg}
		if err := archive.WriteHeader(header); err != nil {
			return err
		}
		if _, err := archive.Write(data); err != nil {
			return err
		}
	}
	if err := archive.Close(); err != nil {
		return err
	}
	if err := compressed.Close(); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	good = true
	return nil
}

func readRegularFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("expected a regular file within the size limit")
	}
	return os.ReadFile(path)
}

func bootstrapOverSSH(args []string) error {
	flags := flag.NewFlagSet("bootstrap ssh", flag.ContinueOnError)
	bundlePath := flags.String("bundle", "", "prepared bootstrap bundle")
	signersPath := flags.String("release-signers", "", "independently trusted release allowed-signers file")
	version := flags.String("version", "", "expected release version in the bundle")
	target := flags.String("target", "", "SSH destination user@host or configured host alias")
	options := parseBootstrapInstallOptions(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *bundlePath == "" || *signersPath == "" || *version == "" || *target == "" {
		return errors.New("usage: shellless bootstrap ssh -bundle FILE -release-signers FILE -version VERSION -target user@host [-transport tailcat|tcp] [-listen HOST:PORT] [-enrollment-listen HOST:PORT]")
	}
	if err := options.validate(); err != nil {
		return err
	}
	if strings.HasPrefix(*target, "-") || strings.ContainsAny(*target, " \t\r\n'\";$&|<>`") {
		return errors.New("SSH target must be a host alias or user@host without shell metacharacters")
	}
	stage, media, err := verifyBootstrapBundle(*bundlePath, *signersPath, *version)
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if runtime.GOOS != "linux" {
		return errors.New("SSH bootstrap currently supports Linux targets only")
	}
	transferPath := filepath.Join(stage, "transfer.tar.gz")
	if err := writeBootstrapBundle(transferPath, media, filepath.Join(stage, "release"),
		filepath.Join(stage, "allowed_signers"), filepath.Join(stage, "policy.json"),
		filepath.Join(stage, "policy-authority.pub")); err != nil {
		return fmt.Errorf("stage verified bundle: %w", err)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	remoteDir := "/tmp/shellless-bootstrap-" + hex.EncodeToString(nonce[:])
	remoteArchive := remoteDir + "/media.tar.gz"
	transfer, err := os.Open(transferPath)
	if err != nil {
		return err
	}
	transferErr := runBootstrapSSH(*target, "umask 077; mkdir -m 700 "+shellQuote(remoteDir)+" && cat > "+shellQuote(remoteArchive), transfer)
	closeErr := transfer.Close()
	if transferErr != nil {
		cleanup := "rm -rf -- " + shellQuote(remoteDir)
		_ = runBootstrapSSH(*target, cleanup, nil)
		return fmt.Errorf("send bootstrap bundle: %w", transferErr)
	}
	if closeErr != nil {
		return closeErr
	}
	installCommand := remoteBootstrapCommand(remoteDir, media, options)
	if err := runBootstrapSSH(*target, installCommand, nil); err != nil {
		cleanup := "rm -rf -- " + shellQuote(remoteDir)
		_ = runBootstrapSSH(*target, cleanup, nil)
		return fmt.Errorf("remote bootstrap failed: %w", err)
	}
	return nil
}

func installBootstrapMedia(args []string) error {
	flags := flag.NewFlagSet("bootstrap install", flag.ContinueOnError)
	bundlePath := flags.String("bundle", "", "prepared bootstrap bundle")
	signersPath := flags.String("release-signers", "", "independently trusted release allowed-signers file")
	version := flags.String("version", "", "expected release version in the bundle")
	options := parseBootstrapInstallOptions(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *bundlePath == "" || *signersPath == "" || *version == "" {
		return errors.New("usage: shellless bootstrap install -bundle FILE -release-signers FILE -version VERSION [-transport tailcat|tcp] [-listen HOST:PORT] [-enrollment-listen HOST:PORT]")
	}
	if err := options.validate(); err != nil {
		return err
	}
	stage, media, err := verifyBootstrapBundle(*bundlePath, *signersPath, *version)
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if runtime.GOOS != "linux" || runtime.GOARCH != media.Architecture {
		return fmt.Errorf("bundle targets linux/%s; current host is %s/%s", media.Architecture, runtime.GOOS, runtime.GOARCH)
	}
	agentPath := filepath.Join(stage, "release", "shellless-agent-linux-"+media.Architecture)
	command := exec.Command(agentPath, "install",
		"-policy", filepath.Join(stage, "policy.json"),
		"-policy-authority-key", filepath.Join(stage, "policy-authority.pub"),
		"-transport", options.transport,
		"-listen", options.listen,
		"-enrollment-listen", options.enrollmentListen)
	command.Stdin = os.Stdin
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("install from bootstrap media: %w", err)
	}
	return nil
}

func verifyBootstrapBundle(bundlePath, trustedSigners, expectedVersion string) (string, bootstrapMedia, error) {
	stage, err := os.MkdirTemp("", "shellless-bootstrap-verify-*")
	if err != nil {
		return "", bootstrapMedia{}, err
	}
	cleanup := func(err error) (string, bootstrapMedia, error) {
		os.RemoveAll(stage)
		return "", bootstrapMedia{}, err
	}
	if err := extractBootstrapBundle(bundlePath, stage); err != nil {
		return cleanup(err)
	}
	metadata, err := os.ReadFile(filepath.Join(stage, "bootstrap.json"))
	if err != nil {
		return cleanup(err)
	}
	var media bootstrapMedia
	if err := json.Unmarshal(metadata, &media); err != nil {
		return cleanup(err)
	}
	if media.Version != expectedVersion {
		return cleanup(fmt.Errorf("bundle version %q does not match expected version %q", media.Version, expectedVersion))
	}
	validated, err := newBootstrapMedia(media.Version, media.Architecture)
	if err != nil || validated != media || media.Format != 1 {
		return cleanup(errors.New("invalid bootstrap metadata"))
	}
	trusted, err := readRegularFile(trustedSigners, 1<<20)
	if err != nil {
		return cleanup(fmt.Errorf("read trusted release signers: %w", err))
	}
	packaged, err := readRegularFile(filepath.Join(stage, "allowed_signers"), 1<<20)
	if err != nil || string(packaged) != string(trusted) {
		return cleanup(errors.New("bundle release signers do not match the independently trusted signers file"))
	}
	if err := verifyReleaseDirectory(filepath.Join(stage, "release"), trustedSigners, media.Version, media.Architecture); err != nil {
		return cleanup(fmt.Errorf("verify bundled release: %w", err))
	}
	if _, _, err := localfiles.LoadSignedPolicyWithAuthority(filepath.Join(stage, "policy.json"),
		filepath.Join(stage, "policy-authority.pub")); err != nil {
		return cleanup(fmt.Errorf("verify bundled endpoint policy: %w", err))
	}
	return stage, media, nil
}

func extractBootstrapBundle(bundlePath, destination string) error {
	info, err := os.Stat(bundlePath)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > bootstrapBundleLimit {
		return errors.New("bootstrap bundle must be a regular file within the size limit")
	}
	file, err := os.Open(bundlePath)
	if err != nil {
		return err
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer compressed.Close()
	archive := tar.NewReader(io.LimitReader(compressed, bootstrapBundleLimit))
	allowed := map[string]bool{"bootstrap.json": true, "allowed_signers": true, "policy.json": true, "policy-authority.pub": true}
	for _, arch := range []string{"amd64", "arm64"} {
		for _, name := range releaseFiles(arch) {
			allowed["release/"+name] = true
		}
	}
	seen := make(map[string]bool)
	var total int64
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := filepath.ToSlash(filepath.Clean(header.Name))
		if name != header.Name || !allowed[name] || seen[name] || header.Typeflag != tar.TypeReg || header.Size < 0 {
			return fmt.Errorf("unexpected or unsafe bundle entry %q", header.Name)
		}
		total += header.Size
		if total > bootstrapBundleLimit {
			return errors.New("bootstrap bundle exceeds the expanded size limit")
		}
		seen[name] = true
		path := filepath.Join(destination, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		mode := os.FileMode(0600)
		if strings.HasPrefix(name, "release/shellless-") && !strings.HasSuffix(name, ".sig") &&
			!strings.HasSuffix(name, ".txt") && !strings.HasSuffix(name, ".tar.gz") {
			mode = 0700
		}
		out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(out, archive, header.Size)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	if _, err := io.Copy(io.Discard, compressed); err != nil {
		return fmt.Errorf("finish reading compressed bundle: %w", err)
	}
	for name := range allowed {
		if strings.HasPrefix(name, "release/") {
			continue
		}
		if !seen[name] {
			return fmt.Errorf("bootstrap bundle is missing %s", name)
		}
	}
	metadata, err := os.ReadFile(filepath.Join(destination, "bootstrap.json"))
	if err != nil {
		return err
	}
	var media bootstrapMedia
	if err := json.Unmarshal(metadata, &media); err != nil {
		return err
	}
	for _, name := range releaseFiles(media.Architecture) {
		if !seen["release/"+name] {
			return fmt.Errorf("bootstrap bundle is missing release/%s", name)
		}
	}
	return nil
}

func remoteBootstrapCommand(remoteDir string, media bootstrapMedia, options bootstrapInstallOptions) string {
	archPattern := "Linux:x86_64) target_arch=amd64 ;; Linux:aarch64|Linux:arm64) target_arch=arm64 ;; *) echo 'unsupported target platform' >&2; exit 1 ;;"
	command := "set -eu; d=" + shellQuote(remoteDir) + "; trap 'rm -rf -- \"$d\"' EXIT HUP INT TERM; " +
		"test \"$(uname -s)\" = Linux; case \"$(uname -s):$(uname -m)\" in " + archPattern + " esac; " +
		"test \"$target_arch\" = " + shellQuote(media.Architecture) + "; " +
		"tar -xzf \"$d/media.tar.gz\" -C \"$d\"; " +
		"\"$d/release/shellless-agent-linux-" + media.Architecture + "\" install " +
		"-policy \"$d/policy.json\" -policy-authority-key \"$d/policy-authority.pub\" " +
		"-transport " + shellQuote(options.transport) + " -listen " + shellQuote(options.listen) +
		" -enrollment-listen " + shellQuote(options.enrollmentListen) + "; " +
		"i=0; while [ \"$i\" -lt 60 ] && [ ! -s \"$HOME/.local/share/shellless/enrollment-info\" ]; do sleep 1; i=$((i + 1)); done; " +
		"test -s \"$HOME/.local/share/shellless/enrollment-info\"; " +
		"printf '\\nSHELLLESS_BOOTSTRAP_ENROLLMENT\\n'; cat \"$HOME/.local/share/shellless/enrollment-info\"; " +
		"if [ " + shellQuote(options.transport) + " = tailcat ]; then " +
		"i=0; while [ \"$i\" -lt 60 ] && [ ! -s \"$HOME/.local/share/shellless/tailcat-address\" ]; do sleep 1; i=$((i + 1)); done; " +
		"test -s \"$HOME/.local/share/shellless/tailcat-address\"; " +
		"printf '\\nSHELLLESS_BOOTSTRAP_ROUTE\\n'; cat \"$HOME/.local/share/shellless/tailcat-address\"; fi"
	return command
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func runBootstrapSSH(target, remoteCommand string, input io.Reader) error {
	command := exec.Command("ssh", "-T", "-o", "StrictHostKeyChecking=yes", target, remoteCommand)
	command.Stdin = input
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	return command.Run()
}
