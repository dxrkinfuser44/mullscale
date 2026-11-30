# Split-tunnel rules

Status: normative for `burrow_core::split_tunnel`. Wire types: `burrow.v1.SplitTunnelRule` and friends. Platform enforcement (nftables/cgroups on Linux, the patched daemon's split tunnelling/WFP on Windows) must implement exactly these semantics; `RuleSet::evaluate` is the reference used by the path inspector and by enforcement tests.

## Model

A rule is `action + selector (+ label)`:

* **Action** — `Exclude`: matching traffic bypasses the Mullvad tunnel. `Include`: matching traffic is forced through the tunnel.
* **Selector** — an executable path, an IP/CIDR, or both. With both, the rule matches only when **both** match (AND). At least one is required.
* **Label** — free text (≤ 128 chars, no control/invisible characters); not part of the identity.

Default (no rule matches): the Mullvad tunnel in A/B/C, and the selected Tailscale exit node in D. Split-tunnel rules are currently applied in A/B/C; in D, traffic follows the selected tailnet exit route and rules are ignored.

## Evaluation order (deterministic)

For a flow `(executable?, destination)`:

1. **Not active** (orchestrator not `Active`): `Blocked`.
2. **Tailnet destination** (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) while tailscaled runs (A/B/C/D): `Tailnet`.
3. **Mullvad in-tunnel gateway/DNS destination** (`10.64.0.0/10`, `fc00:bbbb:bbbb:bb01::/64`): `MullvadTunnel`; executable-only rules cannot bypass these routes, including in Mode D.
4. **Protected component** (see below): user rules never apply. tailscaled underlay: tunnel in A/C/D, direct in B (Burrow's own system exclusion). Other protected components always use the Mullvad tunnel.
5. **Mode D**: `Tailnet` (internet traffic uses the selected tailnet exit node; rules ignored).
6. Any matching **Include** ⇒ `MullvadTunnel`. *Include always beats exclude, regardless of prefix length or selector specificity.*
7. Any matching, **non-suspended Exclude** ⇒ `Direct`. Suspended exclusions are skipped (their traffic is tunneled).
8. Otherwise `MullvadTunnel`.

A flow whose originating executable is unknown only matches CIDR-only rules. Results are independent of rule order (tested by property tests).

**Enforcement requirement:** CIDR exclusions must be compiled with an explicit carve-out so that traffic from protected components is never excluded (step 3 precedes steps 5–6). In particular, in Mode A an exclusion covering a DERP/peer address must not let tailscaled's underlay reach it directly.

## Validation (reject, never repair)

Malformed or ambiguous input is rejected with a specific `RuleError`; Burrow never broadens or narrows a rule to make it valid.

### Executable paths (`ExecutablePath::parse(raw, flavor)`)

The flavor (Unix/Windows) is explicit, never inferred from the host.

* Absolute only; must name a file (no trailing separator, not root). Max 4096 bytes.
* No `.`/`..` components, no empty components (`//`), no component starting with `~`.
* No wildcards or expansion characters: `*`, `?`, `[`, `]`, `{`, `}`, `$`, `%`, backtick, `<`, `>`, `|`, `"`. No control or invisible/bidi Unicode characters.
* Unix: case-sensitive; `\` rejected (confusable).
* Windows: `X:\…` drive-letter paths only; `/` normalized to `\`; UNC, `\\?\` and `\\.\` paths rejected; drive-relative `C:foo` and rooted `\foo` rejected; alternate data streams (`:`), trailing dots/spaces, 8.3 short names (`PROGRA~1`) and reserved device names (`CON`, `NUL`, `COM1`, …) rejected; must end in `.exe`; compared case-insensitively (canonical form is lowercased).

### IP/CIDR (`CidrSelector::parse`)

* `a.b.c.d/len`, IPv6 `/len`, or a bare address (host route `/32`/`/128`).
* Rejected: whitespace, zone ids (`%eth0`), leading-zero octets (octal ambiguity), non-canonical prefix spelling (`/08`), **host bits set** (`10.1.2.3/8` → error suggesting `10.0.0.0/8`), IPv4-mapped IPv6.
* **Exclusions only** additionally require:
  * prefix ≥ `/8` (IPv4) or ≥ `/16` (IPv6) — `0.0.0.0/0`, `::/0` and other overbroad exclusions are rejected;
  * no overlap (in either direction) with reserved ranges: `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `255.255.255.255/32`, `100.64.0.0/10` (tailnet), `10.64.0.0/10` (VPN in-tunnel gateway/DNS — so `10.0.0.0/8` is rejected; use `10.0.0.0/10` + `10.128.0.0/9`), `::/128`, `::1/128`, `::ffff:0:0/96`, `fe80::/10`, `ff00::/8`, `fd7a:115c:a1e0::/48` (tailnet), `fc00:bbbb:bbbb:bb01::/64` (VPN in-tunnel). LAN/link-local/multicast access is governed by the "allow LAN" setting, not by split tunnelling.
* Includes may be broad (they can only narrow exclusions).

### Protected components (hard denylist)

User rules (include **and** exclude) may never reference: `burrow-service`, `burrow`, `burrow-ui`, `mullvad-daemon`, `mullvad`, `mullvad-setup`, `burrow-vpn-daemon`, `burrow-daemon`, `tailscaled`, `tailscale`, `tailscale-ipn` — matched by **file name** (case-insensitive on every platform, `.exe` stripped) so copies/renames in other directories are refused too — plus any installed path the service registers via `ProtectedComponents::with_path` (whose file name is then also denied). This guarantees rules cannot exempt `burrow-service`, Mullvad's firewall enforcement or the Mode A tailscaled underlay.

## Canonical rule IDs

`RuleId` = `st-` + 32 lowercase hex characters: the first 128 bits of SHA-256 over the canonical key `v1;{action};exe={flavor}:{len}:{canonical-path}|-;cidr={canonical-cidr}|-`. Equivalent spellings (Windows case or separators, bare address vs `/32`) produce the same id; the label does not affect it; Unix and Windows paths never collide. `RuleId::parse` accepts only that format.

## Rule-set analysis (`analyze`, `RuleSet::new`)

Findings are sorted and independent of input order.

| Kind | Severity | Meaning |
|---|---|---|
| `duplicate` | error | the same canonical rule twice |
| `contradiction` | error | identical selector both included and excluded |
| `shadowed_exclusion` | error | an include covers the whole exclusion — it can never apply |
| `too_many_rules` | error | more than 512 rules |
| `redundant` | warning | a rule is covered by another with the same action |
| `partial_override` | info | an include overrides part of an exclusion (include wins there) |

`RuleSet::new` rejects any set with an error finding and returns the others for display. "Covers" means every flow matched by one selector is matched by the other (executable equal or absent on the covering side; CIDR containing or absent on the covering side).

## Executable identity and policy events

A path is not an identity. For every **exclusion** with an executable selector the service binds the observed identity (`ExecutableIdentity`: file id — `st_dev`/`st_ino` or volume serial/128-bit file id — and/or SHA-256) via `IdentityTracker::bind`. Then:

| Observation | Effect |
|---|---|
| process started from the bound image | `ReapplyProcess` (re-tag; no policy change) |
| process exited | `ForgetProcess` |
| file replaced (different identity) | `Suspend(binary_replaced)` — sticky |
| process started from a different image | `Suspend(process_image_mismatch)` — sticky |
| file missing | `Suspend(path_missing)` |
| exact bound identity re-appears after `path_missing` | `Resume` |
| user re-confirms (explicit `bind`) | `Resume` |

Identity comparison is conservative: every component known on both sides must match and at least one must be known; otherwise the identities differ. Sticky causes are never downgraded to `path_missing` (property-tested), so a replaced binary cannot be resumed by deleting and restoring files. A suspended exclusion's traffic is tunneled. `Suspend`/`Resume` change the policy snapshot: the service calls `RuleSet::set_suspended`, recompiles, and delivers `orchestrator::Event::PolicyInputsChanged` (which re-runs apply → verify).

Include rules are never bound or suspended: suspending an include could let an overlapping exclusion apply, i.e. weaken policy.

## UI explanation

`RuleSet::evaluate` returns a `Decision` with the egress, the deciding rule and an ordered human-readable explanation; `PathInspector` (`InspectPath` RPC) surfaces it verbatim. Rule-editing UIs should display `RuleFinding`s from `ValidateSplitTunnelRules` before saving.
