# Windows VM side-by-side harness

Full design and test matrix: [`docs/testing/windows-vm-harness.md`](../../docs/testing/windows-vm-harness.md).

**Never run any of this on your own PC's network stack.** Host scripts only drive one named
Hyper-V VM; guest scripts refuse to run without `C:\burrow-test-vm.marker` naming that VM.

## Layout

| Path | Runs on | Purpose |
|---|---|---|
| `lib/BurrowVmGuard.psm1` | both | `Assert-HostSide`, `Assert-GuestSide` (marker + VM model check) |
| `lib/StateDiff.psm1` | both | pure snapshot flatten/diff, no system access |
| `host/New-TestVM.ps1` | Hyper-V host (admin) | `-Phase Create` / `Prepare` / `Checkpoint` |
| `run-matrix.ps1` | Hyper-V host (admin) | restore checkpoint, copy harness, run scenarios, write JUnit |
| `guest/snapshot-state.ps1` | guest | dump services, NRPT, firewall, WFP, adapters, routes to JSON |
| `guest/compare-state.ps1` | guest | diff two snapshots; exit 1 on stock-owned changes |
| `guest/capture.ps1` | guest | pktmon start/stop/convert/summarize |
| `selftest-compare.ps1` | anywhere | diff logic test on `fixtures/*.json` (file-only) |
| `validate-parse.ps1` | anywhere | PowerShell parser check of every script |

## Quick start (on a Hyper-V host you are willing to use for a lab VM)

```powershell
# once, by hand: create an external switch in Hyper-V Manager, e.g. "LabExternal"
.\host\New-TestVM.ps1 -VMName BurrowLab -Phase Create -IsoPath D:\iso\Win11.iso -SwitchName LabExternal
# install Windows in the VM console, create local admin
.\host\New-TestVM.ps1 -VMName BurrowLab -Phase Prepare -Credential (Get-Credential)
.\host\New-TestVM.ps1 -VMName BurrowLab -Phase Checkpoint -CheckpointName clean-os
# inside the VM: install Mullvad VPN 2026.5, Tailscale 1.104.5, Burrow from dist\windows
.\host\New-TestVM.ps1 -VMName BurrowLab -Phase Checkpoint -CheckpointName apps-installed
.\run-matrix.ps1 -VMName BurrowLab -Credential $cred -Checkpoint apps-installed
.\run-matrix.ps1 -VMName BurrowLab -Credential $cred -Checkpoint apps-installed -MullvadAccountFile .\acct.txt -Scenario S2,S3,S6,S7,L1,L2,L3
```

Repeat with a second checkpoint chain for Mullvad 2026.6.

## Local checks (safe on any machine)

```powershell
pwsh -File tests/windows/validate-parse.ps1
pwsh -File tests/windows/selftest-compare.ps1
```
