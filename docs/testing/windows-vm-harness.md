# Burrow Windows VM Side-by-Side Test Harness

This harness checks the claims in [`side-by-side.md`](../design/side-by-side.md) §5 that
have never run on a machine: Burrow's own daemon (`BurrowVpnd`) and `burrow-tailnetd`
running next to the **stock** Mullvad VPN app and the **stock** Tailscale app on the same
Windows 11 install, without deleting, re-pointing or bypassing anything the stock apps own.

It runs **only inside a disposable Hyper-V VM**. Running either tunnel on the owner's PC
can cut remote access and leave persistent WFP block filters behind
([`threat-model.md`](../security/threat-model.md)). Nothing in this harness targets the
Hyper-V host:

* Every script takes a mandatory `-VMName`.
* Host-side scripts only call Hyper-V cmdlets on that exact VM (`Get-VM -Name`, wildcard
  characters refused) and reach the guest only through PowerShell Direct
  (`New-PSSession -VMName` / `Invoke-Command`). They refuse to run if the host itself
  carries the guest marker, or if `-VMName` equals the host's computer name.
* Guest-side scripts refuse to do anything unless `C:\burrow-test-vm.marker` exists, its
  JSON names the same `-VMName`, and WMI reports the machine model as `Virtual Machine`.
  The marker is written only by `New-TestVM.ps1 -Phase Prepare` through PowerShell Direct.
* The harness never changes Hyper-V switches, the host network, or host firewall. The
  external switch is created by the operator by hand (once), not by a script.

The operator-facing quick start is [`tests/windows/README.md`](../../tests/windows/README.md).

## 1. Building the VM

| Item | Value |
|---|---|
| Hypervisor | Hyper-V, Generation 2, Secure Boot (Microsoft Windows template), vTPM on |
| Guest OS | Windows 11 Pro/Enterprise 24H2 or later, local admin account, fully updated |
| Memory / CPU | 4 GB dynamic, 2 vCPU, 64 GB dynamic VHDX |
| Network | one NIC on an **external** virtual switch (operator creates it once in Hyper-V Manager; the scripts only *use* an existing switch by name) |
| Integration services | Guest Service Interface enabled (for `Copy-VMFile` fallback); PowerShell Direct needs nothing else |
| Checkpoints | Standard checkpoints (so services and drivers are captured), automatic checkpoints off |

Host-side steps (`tests/windows/host/New-TestVM.ps1`):

1. `-Phase Create`: `New-VM` + `Set-VMFirmware` + `Enable-VMTPM` + `Set-VMProcessor`
   + `Add-VMDvdDrive` for the ISO. Refuses if a VM of that name already exists.
2. Install Windows by hand from the ISO console.
3. `-Phase Prepare`: over PowerShell Direct, writes the marker file, creates
   `C:\burrow-test\`, copies the harness, enables `pktmon` (built in), and sets the
   power plan to never sleep. Then checkpoint `clean-os`.
4. Install inside the guest by hand (or `-Phase Install` with installers copied in):
   * **Mullvad VPN 2026.5** (stock, from mullvad.net; repeat the matrix with **2026.6**
     using a second checkpoint chain).
   * **Tailscale 1.104.5** (stock MSI), logged in to a throw-away tailnet.
   * **Burrow** from `dist/windows` (MSI/zip built on the dev machine, copied in with
     `Copy-VMFile` or `Copy-Item -ToSession`).
   * Checkpoint `apps-installed` (stock apps idle, Burrow idle).

`run-matrix.ps1` restores `apps-installed` before every scenario, so each scenario
starts from the same state and nothing accumulates.

## 2. What is compared

`guest/snapshot-state.ps1` writes one JSON document. `guest/compare-state.ps1` flattens two
of them to `path = value` pairs and classifies every path:

| Section | Source | Class |
|---|---|---|
| `services.<name>` | `Get-CimInstance Win32_Service` + `sc.exe qc` for `MullvadVPN`, `Tailscale`, `mullvad-split-tunnel`, `wintun`, `WireGuard*` driver services (`Win32_SystemDriver`) | **stock** (state/PID excluded — only configuration: binary path, start mode, account, description) |
| `nrpt.ruleIds` | `HKLM\SOFTWARE\Tailscale IPN` value `NRPTRuleIDs` | **stock** |
| `nrpt.rules.<id>` | `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\<id>` (all values) | **stock** |
| `firewall.<name>` | `Get-NetFirewallRule` whose name or display name matches `Tailscale*` / `Mullvad*`, with address/port filters | **stock** |
| `wfp.stock.<providerKey>` | `netsh wfp show state` (providers) + `netsh wfp show filters` XML, grouped by provider; a provider is stock when its display name matches `^(Mullvad VPN|Tailscale)` | **stock** (filter key, name, layer, sublayer, action, weight, flags) |
| `wfp.other.<providerKey>` | other providers, incl. `Burrow VPN daemon*` | info |
| `adapters`, `routes` | `Get-NetAdapter`, `Get-NetRoute` | info |

Any **added, removed or changed** stock path fails the comparison. Info paths are listed
but never fail. Because the stock Mullvad daemon recreates *dynamic* filters on every state
change, the stock app must be in the same state (idle or connected) in both snapshots;
the matrix is written that way.

## 3. Test matrix

Scenario IDs match `run-matrix.ps1 -Scenario`. "Account" = needs a real Mullvad account
number (supply with `-MullvadAccountFile` on the host; it is copied into the guest only for
that scenario and deleted afterwards).

| ID | Setup | Action | Pass criteria | Account |
|---|---|---|---|---|
| S1 `IdleCoexist` | both installed, both idle | snapshot, start `BurrowVpnd` + `burrow-service`, wait 60 s, stop, snapshot | compare: zero stock changes; `MullvadVPN` and `Tailscale` services still running; `mullvad-split-tunnel` ImagePath unchanged | no* |
| S2 `StockFirstThenBurrow` | stock Mullvad connected | snapshot, `burrow connect` | `burrow status` reports `Blocked`/refused with reason `ExternalVpnActive`; stock still `Connected`; compare: zero stock changes | yes |
| S3 `BurrowFirstThenStock` | Burrow connected (Mode A), stock disconnected, lockdown off | start pktmon on physical NIC, `mullvad connect` | Burrow enters `Blocked(ExternalVpnActive)` within 10 s, `burrow-tailnetd` process gone; capture: no packet to non-relay destinations from the guest's physical address during the transition other than DHCP/ARP/NDP and the stock relay handshake | yes |
| S4 `TailnetdNrptFirewall` | stock Tailscale connected with MagicDNS on | snapshot, `burrow-tailnetd` start (userspace flavour), wait for `Running`, stop, snapshot | `NRPTRuleIDs` and every `DnsPolicyConfig` key identical; `Tailscale-In` (and all `Tailscale*`) firewall rules identical; Tailscale WFP provider filters identical; stock `tailscale status` still `Running` | no |
| S5 `SplitTunnelDriver` | both installed | snapshot, Burrow install/upgrade/uninstall cycle + daemon start/stop, snapshot | `mullvad-split-tunnel` service config (ImagePath, Start, Type, ErrorControl) identical; Burrow log says split tunnelling unavailable | no |
| S6 `WfpStockUntouched` | stock Mullvad idle with lockdown off, then with "Always require VPN" on (two runs) | snapshot, Burrow connect/disconnect (run 1) or arbiter refusal (run 2), snapshot | `wfp.stock.*` identical; `Burrow VPN daemon*` providers exist only while Burrow is connected (info) | yes |
| S7 `UnderlayCapture` | Burrow connected Mode A, userspace tailnetd, stock Tailscale idle | pktmon on physical NIC; `curl --socks5-hostname 127.0.0.1:1055` to a tailnet peer HTTP service and `ping` via `tailscale --socket … ping`; 60 s | pcapng: every non-link-local IP packet from the guest is UDP to the selected relay `ip:port`; no TCP/UDP to tailnet DERP/peer addresses or 100.64.0.0/10 on the wire | yes |
| L1 `LeaseAdopt` | stock Mullvad logged in | `burrow device adopt` | Burrow uses the same device (`mullvad account get` device name equals Burrow's); stock app shows logged-out or "device in use" notice only, no device revoked | yes |
| L2 `LeaseSwitchBack` | after L1 | `burrow device release`, connect stock | stock connects with the same device; Burrow reports lease released | yes |
| L3 `LeaseSelfHeal` | after L1, Burrow uninstalled | open stock app | stock app re-logs in / rotates key on its own without user action; account device count unchanged | yes |

\* S1 needs no account; the stock app is simply logged out.

Device-lease scenarios (L1–L3) follow [`dual-boot-device.md`](../design/dual-boot-device.md)
§9 and **cannot be automated without a real account**; `run-matrix.ps1` marks them `SKIP`
unless `-MullvadAccountFile` is given, and even then they pause for operator confirmation
at the steps that need the stock GUI.

## 4. Packet capture

`guest/capture.ps1 -Action Start|Stop|Convert`:

* `pktmon filter remove` then `pktmon filter add` for UDP (and, separately, all IP) so
  that the ETL holds every frame of the physical NIC; the NIC is chosen by
  `pktmon list` matching the `Get-NetAdapter -Physical` index (Hyper-V synthetic NIC).
* `pktmon start --capture --comp <id> --pkt-size 0 --file-name C:\burrow-test\cap\<scenario>.etl`
* `pktmon stop`; `pktmon etl2pcap <etl> --out <pcapng>`; the host pulls the pcapng back.
* Analysis is in the guest with `pktmon etl2txt` parsed by `capture.ps1 -Action Summarize
  -AllowedUdp <relay-ip>:<port>` (no Wireshark needed): every IPv4/IPv6 tuple not in the
  allow list (DHCP, ARP, NDP, link-local excluded) is a failure.

## 5. Report

`run-matrix.ps1` writes `results\<timestamp>\junit.xml` and `summary.txt` on the host (one
`testcase` per scenario, `failure` with the diff text, `skipped` for account scenarios),
plus each scenario's snapshots, diffs and pcapng.

## 6. Self-test that runs anywhere

`tests/windows/selftest-compare.ps1` loads only `lib/StateDiff.psm1` (pure functions, no
system access) and diffs the synthetic snapshots under `tests/windows/fixtures/`. It is the
only part that may be executed on a development machine. `tests/windows/validate-parse.ps1`
runs the PowerShell parser over every script.

## 7. Not verified

None of the VM scenarios has run yet. Known gaps: `netsh wfp show filters` XML element
names were written from documentation and may need adjusting on first run;
`pktmon etl2txt` text format varies between Windows builds, so `Summarize` is conservative
(unparsed lines count as failures).
