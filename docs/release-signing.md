# Sign and publish a Linux release

Shellless uses a dedicated OpenSSH release signing key. GitHub Actions builds
and tests the Linux packages with disposable keys. A maintainer signs the
tested files on a trusted machine. GitHub does not hold or use the production
release key, and this procedure does not use GitHub or Sigstore to sign
production releases. The release key is separate from the SSH
transport, operator, approver, and receipt keys in the
[deployment guide](deploy-linux.md).

## Set up the release key

Generate one Ed25519 key on your signing machine. Use a new filename and enter
a strong passphrase when prompted. The same key signs both architectures.

```sh
mkdir -p "$HOME/.ssh"
key="$HOME/.ssh/shellless-release"
ssh-keygen -t ed25519 -a 64 -C "Shellless release signing" -f "$key"
ssh-keygen -lf "$key.pub"
```

Keep the private key in `$key` on the signing machine, with a secure backup.
Keep its passphrase separate. The `.pub` file and its fingerprint are for
distribution. Share the public key or confirm its fingerprint through a trusted
channel independent of the release download.

If your signing machine has an SSH agent, you can load the key and give the
signing script its public key path. The passphrase prompt stays on that machine.

```sh
ssh-add "$key"
```

## Verify the CI candidates

Use the signed trial packages from a completed validation run for the exact
commit you intend to tag. Both native Linux jobs must have passed. Extract the
AMD64 and ARM64 packages into separate directories. Each contains the trial
manifest, detached signatures, and `test-allowed-signers`. Get the verification
script from a trusted checkout of the reviewed source.

For the first release, change into the top-level directory of the extracted
offline bundle. It contains `verified-ci/amd64`, `verified-ci/arm64`, and
`tools/`. If you prefer to run from a trusted source checkout, set `work`
to the absolute path of the extracted bundle and `tool_dir` to the absolute
path of the checkout's `scripts/`.

```sh
work="$PWD"
tool_dir="$work/tools"
(
  set -eu
  for arch in amd64 arm64; do
    candidate="$work/verified-ci/$arch"
    "$tool_dir/verify-linux" "$arch" v0.0.0-ci \
      "$candidate/test-allowed-signers" "$candidate"
    cat "$candidate/manifest.txt"
  done
)
```

Before downloading, record the repository, commit, tag being prepared, and
successful validation run ID. Confirm the run checked out that exact commit
and that both native Linux jobs succeeded. Compare each candidate manifest's
hashes with the job summary. Verify the candidate signatures with the
`test-allowed-signers` file shipped in that candidate. These disposable keys
only establish that the candidate matches the CI package; they are not
production trust anchors.

Keep a small release record with the source commit, validation run URL and ID,
candidate manifest hashes, production key fingerprint, and final archive
hashes. The offline release signature covers the package bytes and manifest;
the maintainer's release record links those verified bytes to the reviewed
source commit and CI run. This is an explicit human verification step, not a
GitHub-issued build attestation.

## Sign both packages

With `work` and `tool_dir` set as above, create a fresh staging directory for
each architecture.
Copy only the two executables and the notices archive. The signing script adds
detached binary signatures and a signed manifest with the intended version.

```sh
(
  set -eu
  version=v0.1.0
  key="$HOME/.ssh/shellless-release"
  signing_key="$key"      # Use "$key.pub" if the private key is in ssh-agent.
  out="$work/production"
  mkdir "$out"

  awk '{print "shellless-release", $1, $2}' "$key.pub" > "$out/release-allowed-signers"

  for arch in amd64 arm64; do
    candidate="$work/verified-ci/$arch"
    package="$out/shellless-linux-$arch"
    mkdir "$package"
    cp "$candidate/shellless-linux-$arch" \
       "$candidate/shellless-agent-linux-$arch" \
       "$candidate/notices-linux-$arch.tar.gz" "$package/"
    sed '1d' "$candidate/manifest.txt" | (cd "$package" && sha256sum -c)

    "$tool_dir/sign-linux" "$arch" "$version" "$signing_key" "$package"
    "$tool_dir/verify-linux" "$arch" "$version" "$out/release-allowed-signers" "$package"
    tar -czf "$out/shellless-$version-linux-$arch.tar.gz" -C "$out" "shellless-linux-$arch"
  done
)
```

## Publish on GitHub

Create a draft GitHub Release for the exact tested commit and tag it with the
version in the signed manifests. Add the release notes and both
`shellless-v0.1.0-linux-*.tar.gz` packages. Extract the uploaded packages and
verify them with the production `release-allowed-signers` before publishing.

Share the production allowed signers file through an independent trusted
channel. To verify a downloaded AMD64 package from the repository checkout,
extract it and run:

```sh
scripts/verify-linux amd64 v0.1.0 /trusted/path/release-allowed-signers shellless-linux-amd64
```

Use `arm64` and the corresponding package directory for ARM64.

## Rotate the release key

Rotate before a planned retirement, rather than waiting until the old key is
unavailable. Generate a new key on the trusted signing machine, record both
fingerprints, and verify a dummy package with the new key before using it for a
release. Do not overwrite or reuse the old private key file.

Publish a transition notice through an authenticated channel independent of
release downloads. Include the old and new fingerprints, the effective release
version or date, and the reason for rotation. When the old key is still
trusted, sign the exact transition notice with both keys (for example, using
`ssh-keygen -Y sign` with namespace `shellless-release-transition`). Verify
both signatures against the corresponding public keys before distributing the
notice. A verifier should trust the new key only after checking this transition
or confirming the new fingerprint through that independent channel.

Keep old public keys and their signed transition notices for historical
verification. The allowed-signers file can contain multiple entries with the
same `shellless-release` principal during an overlap period; use the new key
for new releases after the announced cutoff. Remove the old key from the
current trust file after the overlap, while retaining a separate historical
trust file for old releases. A compromise or loss of the old private key
cannot be repaired by a transition signed only by that key: announce the
replacement fingerprint through the independent authenticated channel and
record that old signatures after the compromise date are not trusted.

## Exercise the signing scripts with a throwaway key

This local smoke run builds a package, signs it with a newly generated
temporary key, verifies it, and removes the key and package when it exits. It
does not publish anything or create a production trust anchor. Run it from the
repository root on Linux with Go, OpenSSH, binutils, and tar installed:

```sh
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ssh-keygen -q -t ed25519 -N '' -C shellless-dummy-release -f "$work/dummy-key"
chmod 600 "$work/dummy-key"
awk '{print "shellless-release", $1, $2}' "$work/dummy-key.pub" > "$work/allowed-signers"
scripts/release-linux amd64 v0.0.0-dummy "$work/dummy-key" "$work/package"
scripts/verify-linux amd64 v0.0.0-dummy "$work/allowed-signers" "$work/package"
tar -czf "$work/shellless-v0.0.0-dummy-linux-amd64.tar.gz" -C "$work" package
tar -tzf "$work/shellless-v0.0.0-dummy-linux-amd64.tar.gz"
```

The test key must never be distributed or reused. A successful run confirms
that the current build, signing, verification, and archive steps work
together; it does not validate the independent CI review or a real key
rotation.
