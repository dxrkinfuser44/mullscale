# burrow-monitor

Per-process resource sampler for Burrow and the stock VPN daemons it sits
beside. PowerShell 7 + a small C# file compiled at run time (`Add-Type`); no
Rust crate, so nothing here is in the Cargo workspace.

Read-only by construction: every counter comes from one
`NtQuerySystemInformation(SystemProcessInformation)` call per tick. No process
handle is opened, no admin rights are needed, and nothing talks to
`mullvad-daemon`, `tailscaled` or `tailscale-ipn`.

| column | source / method |
|---|---|
| `cpu_pct` | per-process **CycleTime** delta / TSC Hz × 100 (% of one logical CPU). Cycle-accurate. TSC Hz = nominal `~MHz` (registry), cross-checked by a 1 s cycle-sum calibration printed at start. |
| `cpu_tick_pct` | user+kernel time delta (what `Get-Process` shows). Tick-sampled at 15.6 ms: low-duty processes read 0 or a 1.56 % spike. For comparison only. |
| `ws_mib`, `ws_private_mib`, `private_mib` | WorkingSetSize, WorkingSetPrivateSize, PrivatePageCount (commit). |
| `handles`, `threads` | HandleCount, NumberOfThreads. |
| `cswitch_per_s` | sum of the threads' ContextSwitches deltas: proxy for wakeups. |
| `*_ops_s`, `*_kib_s` | Read/Write/Other operation and transfer counts (file, pipe, socket, device I/O). |
| `page_faults_s` | PageFaultCount delta. |

Rates divide by the measured time between ticks, and ticks are scheduled on
an absolute grid so query cost does not drift. The first tick of each
process only primes the deltas.

## Run

```powershell
# ad-hoc: sample named processes for 60 s at 1 Hz
pwsh tools/burrow-monitor/monitor.ps1 -Scenario idle -Names burrow-ui,mullvad-daemon -Out idle.csv

# full baseline (release builds; ~16 min): CSVs + perf logs into docs/perf/data
cargo build --release -p burrow-ui -p burrow-cli
pwsh tools/burrow-monitor/run-baseline.ps1            # or -Only ui-home,cli-status

# tables (mean / p95 / max, WS and handle slopes per 10 min)
pwsh tools/burrow-monitor/summarize.ps1 -Csv docs/perf/data/ui-*.csv -OutMd summary.md
```

`run-baseline.ps1` gives each `burrow-ui` run its own temporary `%APPDATA%`
(so the real `%APPDATA%\Burrow\ui.toml` is never read or written), sets
`BURROW_UI_PERF=1` to capture the UI's own render counters, records GPU
engine running time from the `GPU Engine` performance counters, and kills
everything it launched. `burrow-service` is not run: on Windows it only works
under the SCM.
