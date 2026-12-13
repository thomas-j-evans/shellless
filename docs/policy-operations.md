# Policy defined commands

Every operation is selected by the endpoint's locally provisioned policy and
requires its configured approval quorum. `executable` and `arguments` are the
default command. An operation can set `approval_override` to let approvers
authorize an alternate executable, argument vector, or both. Overrides require
at least two independent approvers, who sign the exact proposal. If
`executable_overrides` or `argument_overrides` is present, it narrows that
dimension to the listed alternatives; omit either list to let approvers select
any valid path or bounded vector. The policy's read-only paths and runtime
limits remain fixed for the operation. Approvers see the effective executable,
full argument vector, and which values differ from the defaults.

For a policy-defined read-only command, set these additional operation fields:

```json
{
  "operators": ["alice"],
  "approvers": ["bob", "carol"],
  "quorum": 2,
  "arguments": ["^PRETTY_NAME=", "/usr/lib/os-release"],
  "argument_overrides": [["^ID=", "/usr/lib/os-release"]],
  "executable_overrides": ["/usr/bin/sed"],
  "executable": "/usr/bin/grep",
  "runtime_profile": "readonly-command",
  "timeout_seconds": 5,
  "output_limit_bytes": 2048,
  "read_only_paths": ["/usr/lib/os-release"],
  "approval_override": true
}
```

An operator selects the alternate vector explicitly:

```sh
shellless propose -arguments-json '["^ID=", "/usr/lib/os-release"]' \
  -policy policy.json -policy-authority-key policy-authority.pub \
  -key operator -operator alice grep-os-release
```

To select an approved alternate executable as well, include `-executable`:

```sh
shellless propose -executable /usr/bin/sed \
  -arguments-json '["-n", "/^ID=/p", "/usr/lib/os-release"]' \
  -policy policy.json -policy-authority-key policy-authority.pub \
  -key operator -operator alice grep-os-release
```

If `-executable` or `-arguments-json` is omitted, the policy default is used.
When `approval_override` is enabled and `executable_overrides` is omitted, an
alternate absolute executable path can be proposed; the agent validates that
it is a canonical executable outside reserved paths, and the configured
approval quorum must sign that exact request. When the policy lists
`executable_overrides`, only the default and those listed paths are available.
Argument overrides follow the same pattern, with bounded vectors.

Place that object under the operation's name in the policy `operations` map.
`arguments` is an exact vector; Shellless never concatenates it into a command
string. The executable must be an absolute, canonical file path. The profile
exposes `/usr` read-only and mounts a policy-selected executable outside
`/usr` as a read-only file. Runtime bounds are 1–300 seconds and at most
16 KiB for each output stream. Read-only paths
must be absolute, canonical, existing paths and cannot expose `/proc`, `/sys`,
`/dev`, `/run`, `/tmp`, or the agent's configuration and state directories. Bubblewrap
and the syscall filter must establish the confinement or execution fails
closed.

The proposal signature binds the selected executable and exact arguments. The
policy digest binds the defaults, permitted override paths/vectors, profile,
limits, read-only paths, operator and approver assignments, and quorum. Use `shellless inspect`
with both the signed policy and trusted authority key before approving to
display these effective settings. A proposal or policy change after inspection
produces a different digest and invalidates the approval.

The agent and operator tools require the signed policy document and the
separately trusted authority public key. After changing the source policy,
sign the new contents with the offline authority and distribute the signed
document and public key through authenticated channels:

```sh
shellless policy-sign -policy policy-source.json -key policy-authority \
  > policy.json
```

This generic profile is not an interactive shell. It denies network access,
host filesystem writes, capabilities, and subprocess creation regardless of
which policy-authorized executable is approved. Some system
administration tools depend on a service socket or helper process and therefore
will not work in this profile. The Bazzite update diagnostic is deferred until
the specific update error and safe read-only evidence can be identified on the
test workstation.
