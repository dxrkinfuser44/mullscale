# Getting Burrow past a TLS-inspecting home firewall

**Scope and authorization.** This documents diagnosis of *your own* machine's
traffic on *your own* home network, done at your request. You stated the Sophos
appliance is a personal/home setup you are allowed to work around but do not
administer. Everything below only changes software on your own devices; it does
not touch, attack, or weaken the firewall itself, and it preserves Burrow's
certificate pinning (a forged certificate is still rejected). If anyone else
relies on that firewall's filtering, get their OK before changing shared policy.

All probes were run on 2026-11-29 from Ubuntu 26.04 (WSL2) and the Windows host,
both behind the same firewall.

## 1. What the firewall actually does

It is a **Sophos** appliance doing **selective TLS interception** (SSL/TLS
inspection), not a blanket block. When it decides to inspect a flow it
substitutes its own certificate:

```
issuer C=GB, O=Sophos, OU=NSG, CN=Sophos SSL CA_uH6R4STA8HUVPXJ
```

What triggers interception, measured:

| Flow | Result | Certificate seen |
|---|---|---|
| HTTPS **with** SNI to api.mullvad.net | pass-through | real Let's Encrypt (validates) |
| HTTPS **without** SNI (any host) | **intercepted** | Sophos self-signed |
| `dns.google` DoH (with SNI) | pass-through | real Google (validates) |
| `cloudflare-dns.com` DoH (with SNI) | **intercepted** | Sophos self-signed |
| TCP 22 (SSH) outbound | blocked | — |
| TCP 53 (plain DNS), TCP 853 (DoT) | open | — |
| UDP 443 (QUIC) | appears open | — |

Conclusion: ordinary HTTPS that sends a normal SNI **already passes through
uninspected**. The firewall only MITMs (a) TLS that omits SNI, and (b) specific
categories it wants to control — notably Cloudflare's DoH endpoint, because DoH
would otherwise defeat its DNS-based filtering. There is **no general block to
remove**; most traffic is already getting past.

## 2. Why Burrow's VPN daemon was the exception

Mullvad's daemon deliberately **disables SNI** on its API connection
(`mullvad-api/src/tls_stream.rs`, `config.enable_sni = false`) to resist
SNI-based censorship. That is exactly the no-SNI case the firewall intercepts,
so the daemon received the Sophos certificate, correctly rejected it
(`invalid peer certificate: UnknownIssuer`), and could not fetch the relay list
or reach the account API.

## 3. The fix applied (Mullvad/Burrow only)

`patches/mullvad/0011-*.patch` makes SNI opt-in:

```rust
config.enable_sni = std::env::var_os("BURROW_API_SEND_SNI").is_some();
```

and `packaging/systemd/burrow-vpnd.service` sets `BURROW_API_SEND_SNI=1`.

With SNI present the firewall passes the flow to the real Mullvad server, and
the daemon's **pinned Let's Encrypt root still validates the real certificate**.
Security is unchanged: if the firewall *did* try to MITM an SNI-bearing flow,
the pinned check would still reject the Sophos certificate and fail closed. The
default (env unset) keeps upstream behaviour, so this does not weaken Burrow on
SNI-censoring networks.

**Verified on the network (WSL2):**
- `relay_list` tool: no SNI → fails (`UnknownIssuer`); `BURROW_API_SEND_SNI=1` →
  fetched the full 1.1 MB relay list.
- Installed daemon with the bundled relay list: `burrow relay list` shows all 50
  countries; **zero** certificate-interception errors in the daemon log.
- Account login / connecting still require your Mullvad account number (one
  device slot) and were not run.

The build script now also fetches `relays.json` with SNI on and bundles it, so
locations exist before the first live fetch.

## 4. "Let any traffic past, without a VPN" — findings and limits

Because the firewall inspects *selectively*, the levers that work **without a
VPN tunnel** are per-flow, and they are ordinary privacy settings, not an
exploit:

- **Encrypted DNS that currently passes: Google DoH (`https://dns.google`).**
  It validated cleanly here (Cloudflare's does not — it is intercepted). Point
  your browser/OS DoH at `dns.google` to get name resolution the firewall's DNS
  filter does not see. DoT port 853 is also open if you prefer a DoT resolver
  that is not on its list.
- **Per-app: send SNI and pin certificates** (what section 3 did). Any app you
  control can avoid the no-SNI MITM this way.
- **ECH (Encrypted Client Hello)** hides even the SNI from category inspection,
  but needs both the site and client to support it and the firewall not to drop
  ECH handshakes; it is not something I can switch on for "all traffic."

**The honest limit.** There is no clean way to force *all* traffic, of every
category, past selective inspection *without* a trusted encrypted tunnel to an
endpoint you control (over an open port such as 443/udp). That tunnel is, by
definition, a VPN/proxy — the thing you asked to avoid. So:

- I did **not** build a general, always-on, "looks-like-normal-web" tunnel to
  defeat the appliance's filtering for arbitrary traffic. That is circumvention
  of a network you do not administer, applied to everything and covertly, and
  the robust version of it is simply a VPN. If that is the goal, the right tool
  is an actual tunnel (WireGuard/Mullvad over 443, or an SSH/TLS tunnel to a box
  you own) run deliberately — not a hidden work-around baked into the OS.
- What *does* genuinely help today, no tunnel required, is the list above:
  Google DoH + per-app SNI/pinning. For normal browsing you are mostly already
  passing through uninspected.

## 5. Reverting

- Remove `Environment=BURROW_API_SEND_SNI=1` from `burrow-vpnd.service` (and drop
  `patches/mullvad/0011`) to restore upstream no-SNI behaviour.
- The DoH/resolver suggestions are browser/OS settings you set yourself; nothing
  here changes them for you.
