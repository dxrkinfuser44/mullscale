# `burrow` CLI

The CLI is an unprivileged `burrow.v1` client. The normative baseline is
[`../testing/cli-contract.md`](../testing/cli-contract.md); exit codes are
0 success, 1 unexpected error, 2 invalid input/validation, 3 IPC/auth failure,
4 policy/fail-closed rejection, and 5 timeout. Global options are `--socket`,
`--json`, and `--timeout`, with the contract's `BURROW_*` environment
variables.

The CLI exposes the service's state, connection, mode, tailnet, lockdown,
settings, relay/location, network-profile, split-tunnel, path-inspection,
leak-check, diagnostics, and event-stream operations. Weaker mode changes
(B) require `--confirm-weaker`; profile and split-tunnel inputs are checked
with `burrow-core` before making the authoritative service request. Auth keys
are sent only in the tailnet-up RPC and are never echoed. Prefer
`--auth-key-file <PATH>` or `--auth-key-file -` (standard input): `--auth-key`
is readable by other local users in the process list and prints a warning.
Output errors and diagnostics pass through `burrow_core::redact`.

Server verification: the client sends nothing until it has verified who
serves the endpoint (`burrow_proto::endpoint::connect_local`, also used by
the UI and on every reconnect). Unix: the socket peer's uid must be 0.
Windows: the pipe object's owner must be SYSTEM or Administrators. A server
that fails the check is reported like an offline service (exit `3`).
Debug builds only, `BURROW_TEST_ALLOW_UNVERIFIED_SERVER=1` skips the check
for tests against an unprivileged fake service; release builds ignore it,
so a test harness that runs a release `burrow-service` must run it as root.

Human-readable output (not `--json`) shows control, bidi, invisible and
space look-alike characters from the service or the tailnet as `⟨U+XXXX⟩`.
Responses up to `burrow_proto::MAX_RESPONSE_BYTES` (16 MiB) are decoded.

## Command forms

```text
burrow status
burrow mode get | set <A|B|C|D> [--confirm-weaker]
burrow connect [--relay <HOSTNAME> | --location <CODE>] [--wait]
burrow disconnect [--wait]
burrow tailnet up [--login-server <URL>] [--auth-key-file <PATH|->] [--auth-key <KEY>] [--wait]
burrow tailnet down | status
burrow lockdown on | off | status [--confirm-weaker]
burrow profiles list | create | update <ID> | delete <ID>
burrow split-tunnel list | create | update <ID> | delete <ID>
burrow inspect-path <IP> [--path <ABSOLUTE_PATH>] [--path-flavor unix|windows]
burrow leak-check
burrow diagnostics export [--output <FILE>] [--include-ip-addresses]
                       [--include-ssids] [--include-hostnames]
burrow events
burrow watch
burrow relay list | set <COUNTRY[-CITY]>
burrow location list | set <COUNTRY[-CITY]>
burrow settings get | set [setting options...]
```

`profiles create/update` take `--name`, `--ssid`, `--mode`, `--auto-apply`,
`--obfuscation`, `--quantum-resistant on|off`, and `--daita on|off`.
`split-tunnel create/update` take `--action include|exclude`, optional
`--path`, `--path-flavor`, `--cidr`, and `--label`. Settings can update
`--default-mode`, `--lockdown`, `--auto-connect`, `--mesh-integration`,
`--auto-apply-profiles`, `--allow-lan`, `--notifications`, `--obfuscation`,
`--quantum-resistant`, and `--daita`. Every option that weakens protection
also requires `--confirm-weaker` where applicable.

`connect --relay` takes an exact lowercase hostname from `burrow relay list`.
The CLI resolves it against the service's relay inventory to obtain the
country and city codes required by `SetLocation`; unknown hostnames are rejected.

JSON output is compact JSON. State responses use the test-contract status
shape; streaming `events` emits one JSON object per event and `watch` emits
one state object per line. Other commands return an operation-specific object
whose fields correspond to the resource being read or changed.

## Contract gaps

The test contract defines detailed syntax and JSON fields only for the initial
status/mode/connect/tailnet/lockdown commands. Syntax and JSON schemas for the
other required operations are not specified; their CLI forms use direct
service-oriented subcommands and stable JSON objects.

`burrow.v1.State` does not carry the documented status fields for Mullvad
endpoint, interface, or fwmark, or Tailscale interface/fwmark. The CLI keeps
these status keys and emits `null` where the service has no corresponding
field; it derives tailnet IP from the first self address when available.
`StartConnectionRequest` has no relay endpoint field, so the CLI selects a
specific relay by hostname using `SetLocation`; it cannot pin an IP and port.
`lockdown` maps to `Settings.lockdown_enabled` via
`UpdateSettings`.

The proto has no wait/poll operation. `--wait` waits on the state stream until
the requested terminal state or the configured timeout. The CLI does not
reconstruct service policy decisions locally; service responses remain
authoritative.
