# Burrow security threat model

This document records security requirements for the planned Burrow architecture. It describes intended controls; it does not claim that the current MullScale prototype implements them.

## Security objective

In Shielded mesh mode (Mode A), Tailscale's underlay and ordinary internet traffic must use the Mullvad tunnel, while tailnet traffic is permitted only through the Tailscale interface and remains protected by Tailscale ACLs. If the service cannot apply and verify the required firewall and routing policy, it must fail closed: keep Mullvad's block state active and stop tailscaled. A successful connection indicator is not a substitute for these checks.

## Assets and trust boundaries

- **Network identity and traffic:** the user's ISP-facing address, DNS requests, tailnet traffic, and the configured mode/policy.
- **Credentials and device state:** Mullvad account material, Tailscale node keys/state, profile configuration, and update-verification keys.
- **Privileged enforcement:** Mullvad tunnel/firewall state, mesh permits, route tables, DNS configuration, and service lifecycle.
- **Unprivileged clients:** GPUI, tray, and CLI communicate with `burrow-service` over an authenticated local IPC endpoint. They must not communicate directly with either daemon.
- **Privileged components:** `burrow-service`, the patched Mullvad daemon, and supervised/adopted `tailscaled` have distinct responsibilities. The OS kernel, firewall/routing mechanisms, and correctly verified binaries are trusted foundations.
- **External inputs:** local IPC requests, network-change events, SSID observations, IP/CIDR and executable selectors, tailnet peers, daemon responses, and update metadata are untrusted until validated.

## Attacker assumptions and limits

Assume an unprivileged local process may attempt unauthorized IPC calls or submit malformed settings; a network can change during transitions; an SSID can be spoofed; a selected executable can be replaced; a peer can send traffic allowed by tailnet policy; and upstream APIs or binaries can change. Administrator/root and kernel compromise are outside the protection boundary. Tailscale account identity is not hidden by Mode A, and the tailnet control plane remains aware of account/device identity.

An SSID is a convenience selector, never proof that a network is trusted. IP/CIDR split rules affect routing, not peer authorization. A file path alone may not provide stable executable identity; platform-specific identity checks and replacement behavior must be defined and tested.

## Required invariants

1. **Mode A underlay:** tailscaled must never be permitted to send its underlay directly over the physical interface.
2. **Atomic enforcement:** establish and verify Mullvad firewall/routing policy before starting tailscaled; policy failure, daemon failure, or unverifiable state transitions to blocked/degraded handling without a clear-network fallback.
3. **Least privilege:** GUI/tray/CLI remain unprivileged; service IPC uses explicit Unix-socket ownership/group or Windows named-pipe ACLs and authorizes each operation.
4. **Validated policy:** reject malformed, conflicting, or ambiguous mode, route, DNS, CIDR, SSID-profile, and executable selectors. Never broaden an exclusion as a recovery fallback.
5. **Safe profile transitions:** unknown networks use Mode A and the strongest protection settings. A saved weaker-mode profile requires explicit user choice and confirmation, remains visibly active, and cannot disable the kill switch merely because its SSID matches.
6. **Protected components:** generic split-tunnel rules cannot exempt `burrow-service`, Mullvad firewall enforcement, or Mode A tailscaled underlay. Protocol and route changes must be applied and verified before reporting the profile active.
7. **Secret hygiene:** do not log credentials, private keys, auth keys, or sensitive LocalAPI payloads. Diagnostics redact secrets and disclose what network/account metadata they contain before export.
8. **Supply-chain integrity:** pin upstream inputs, verify bundled tailscaled and update signatures/checksums, and fail closed on invalid update metadata.

## Abuse cases and required checks

| Abuse case | Required behavior and verification |
| --- | --- |
| Malformed or unauthorized IPC request | Reject with an explicit error; verify unauthenticated clients cannot change mode, firewall, daemon, or account state. |
| Tunnel loss during Mode A | Keep the kill switch active, stop tailscaled or prevent its underlay from escaping, and show blocked/degraded state. Exercise disconnect, sleep/resume, and relay-switch failures. |
| Spoofed or rapidly changing SSID | Treat the SSID only as a selector; never infer trust. Verify unknown/ambiguous networks retain Mode A and mode downgrades require a previously confirmed profile. |
| Overlapping or malformed split-tunnel selectors | Validate addresses/CIDRs and executable identity, define deterministic precedence, and reject ambiguous policy. Test rule overlaps and process/file replacement on both platforms. |
| Stale Tailscale adapter identity or route | Refresh adapter identity on interface changes and verify tailnet routes and WFP/nftables policy before reporting protected state. |
| Diagnostic or log export | Redact credentials and private keys; test representative error and daemon payload paths for accidental disclosure. |
| Invalid or compromised update artifact | Reject unsigned, checksum-mismatched, or unsupported artifacts; never allow the GUI to bypass service-side verification. |

## Phase gates

- **P0:** isolated Linux and Windows experiments show tailnet connectivity with Mullvad lockdown and no Mode A leaks on packet capture.
- **P1/P3:** state-machine, policy snapshot, failure-injection, and OS-level leak/recovery tests pass before modes are exposed.
- **P4:** profile changes, SSID spoof/roaming behavior, split-selector conflicts, and process identity changes are covered on both platforms.
- **P5:** supply-chain checks, redacted diagnostics tests, signed release/update verification, and security review are complete; any unresolved leak bug blocks release.
