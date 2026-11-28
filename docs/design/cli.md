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
are sent only in the tailnet-up RPC and are never echoed. Output errors and
diagnostics pass through `burrow_core::redact`.

## Command forms

```text
burrow status
burrow mode get | set <A|B|C|D> [--confirm-weaker]
burrow connect [--relay <IP:PORT> | --location <CODE>] [--wait]
burrow disconnect [--wait]
burrow tailnet up [--login-server <URL>] [--auth-key <KEY>] [--wait]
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
`StartConnectionRequest` also has no relay endpoint field, and `SetLocation`
accepts a country/city/hostname rather than an arbitrary `IP:PORT`; `connect
--relay` is therefore sent as a location hostname pending a wire-contract
extension. `lockdown` maps to `Settings.lockdown_enabled` via
`UpdateSettings`.

The proto has no wait/poll operation. `--wait` waits on the state stream until
the requested terminal state or the configured timeout. The CLI does not
reconstruct service policy decisions locally; service responses remain
authoritative.
