// burrow-monitor sampler, compiled at run time by monitor.ps1 (Add-Type).
//
// One NtQuerySystemInformation(SystemProcessInformation) call per tick
// returns every process with its counters, so no process handle is opened:
// it works without admin rights for SYSTEM services (mullvad-daemon,
// tailscaled) and never touches their state.
//
// CPU is taken from the per-process CycleTime (TSC cycles, cycle-accurate),
// converted to "% of one core" with a TSC frequency calibrated at start-up.
// The tick-based User+Kernel time (the 15.6 ms-quantised figure Get-Process
// shows) is recorded alongside for comparison.
//
// Context switches are summed over the process's threads: the closest
// non-admin proxy for wakeups.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

namespace BurrowMonitor
{
    public sealed class Proc
    {
        public string Name;
        public long Pid;
        public ulong Cycles;
        public long CpuTicks100ns;      // user + kernel, tick-quantised
        public long WorkingSet;
        public long WorkingSetPrivate;
        public long PrivateBytes;       // commit (PrivatePageCount)
        public long PeakWorkingSet;
        public uint Handles;
        public uint Threads;
        public long ReadOps, WriteOps, OtherOps;
        public long ReadBytes, WriteBytes, OtherBytes;
        public ulong ContextSwitches;
        public uint PageFaults;
    }

    public static class Sampler
    {
        [DllImport("ntdll.dll")]
        static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int retLen);

        const int SystemProcessInformation = 5;
        const int ThreadInfoSize = 80;
        static int _bufLen = 1 << 20;

        public static List<Proc> Snapshot()
        {
            while (true)
            {
                IntPtr buf = Marshal.AllocHGlobal(_bufLen);
                try
                {
                    int ret;
                    int status = NtQuerySystemInformation(SystemProcessInformation, buf, _bufLen, out ret);
                    if (status == unchecked((int)0xC0000004)) // STATUS_INFO_LENGTH_MISMATCH
                    {
                        _bufLen = Math.Max(_bufLen * 2, ret + 65536);
                        continue;
                    }
                    if (status != 0) throw new InvalidOperationException("NtQuerySystemInformation 0x" + status.ToString("X8"));
                    return Parse(buf);
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
        }

        static List<Proc> Parse(IntPtr buf)
        {
            var list = new List<Proc>(512);
            long off = 0;
            while (true)
            {
                IntPtr p = new IntPtr(buf.ToInt64() + off);
                int next = Marshal.ReadInt32(p, 0);
                int nThreads = Marshal.ReadInt32(p, 4);
                var pr = new Proc();
                pr.Threads = (uint)nThreads;
                pr.WorkingSetPrivate = Marshal.ReadInt64(p, 8);
                pr.Cycles = (ulong)Marshal.ReadInt64(p, 24);
                pr.CpuTicks100ns = Marshal.ReadInt64(p, 40) + Marshal.ReadInt64(p, 48);
                short nameLen = Marshal.ReadInt16(p, 56);
                IntPtr nameBuf = Marshal.ReadIntPtr(p, 64);
                pr.Name = nameBuf == IntPtr.Zero ? "Idle" : Marshal.PtrToStringUni(nameBuf, nameLen / 2);
                pr.Pid = Marshal.ReadInt64(p, 80);
                pr.Handles = (uint)Marshal.ReadInt32(p, 96);
                pr.PageFaults = (uint)Marshal.ReadInt32(p, 128);
                pr.PeakWorkingSet = Marshal.ReadInt64(p, 136);
                pr.WorkingSet = Marshal.ReadInt64(p, 144);
                pr.PrivateBytes = Marshal.ReadInt64(p, 200);
                pr.ReadOps = Marshal.ReadInt64(p, 208);
                pr.WriteOps = Marshal.ReadInt64(p, 216);
                pr.OtherOps = Marshal.ReadInt64(p, 224);
                pr.ReadBytes = Marshal.ReadInt64(p, 232);
                pr.WriteBytes = Marshal.ReadInt64(p, 240);
                pr.OtherBytes = Marshal.ReadInt64(p, 248);
                ulong cs = 0;
                for (int i = 0; i < nThreads; i++)
                    cs += (uint)Marshal.ReadInt32(p, 256 + i * ThreadInfoSize + 64);
                pr.ContextSwitches = cs;
                list.Add(pr);
                if (next == 0) break;
                off += next;
            }
            return list;
        }

        /// TSC rate in Hz: sum of every process's cycle delta (Idle included)
        /// over wall time, divided by the logical CPU count.
        public static double CalibrateTscHz(int ms)
        {
            var a = Snapshot(); var sw = Stopwatch.StartNew();
            Thread.Sleep(ms);
            var b = Snapshot(); double dt = sw.Elapsed.TotalSeconds;
            ulong sa = 0, sb = 0;
            foreach (var x in a) sa += x.Cycles;
            foreach (var x in b) sb += x.Cycles;
            return (sb - sa) / dt / Environment.ProcessorCount;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool QueryProcessCycleTime(IntPtr h, out ulong cycles);

        [StructLayout(LayoutKind.Sequential)]
        struct PROCESS_MEMORY_COUNTERS
        {
            public uint cb, PageFaultCount;
            public UIntPtr PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage,
                QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage, PagefileUsage, PeakPagefileUsage;
        }

        [DllImport("psapi.dll", SetLastError = true)]
        static extern bool GetProcessMemoryInfo(IntPtr h, out PROCESS_MEMORY_COUNTERS c, uint cb);

        /// Run a short-lived command to completion and read its totals from
        /// the (still open) process handle: wall ms, cycles, tick CPU ms,
        /// peak working set / peak commit (bytes), exit code.
        public static double[] RunOnce(string exe, string args)
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true
            };
            var sw = Stopwatch.StartNew();
            using (var p = Process.Start(psi))
            {
                p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd();
                p.WaitForExit();
                double wall = sw.Elapsed.TotalMilliseconds;
                ulong cyc; QueryProcessCycleTime(p.Handle, out cyc);
                var mc = new PROCESS_MEMORY_COUNTERS();
                mc.cb = (uint)Marshal.SizeOf(typeof(PROCESS_MEMORY_COUNTERS));
                GetProcessMemoryInfo(p.Handle, out mc, mc.cb);
                return new double[] { wall, cyc, p.TotalProcessorTime.TotalMilliseconds,
                    (double)mc.PeakWorkingSetSize.ToUInt64(), (double)mc.PeakPagefileUsage.ToUInt64(), p.ExitCode };
            }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenThread(uint access, bool inherit, uint tid);
        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")]
        static extern int GetThreadDescription(IntPtr h, out IntPtr desc);
        [DllImport("kernel32.dll")]
        static extern IntPtr LocalFree(IntPtr p);

        static Dictionary<long, ulong> ThreadSwitches(long pid)
        {
            var d = new Dictionary<long, ulong>();
            int len = 1 << 22;
            IntPtr buf = Marshal.AllocHGlobal(len);
            try
            {
                int ret;
                if (NtQuerySystemInformation(SystemProcessInformation, buf, len, out ret) != 0)
                    throw new InvalidOperationException("NtQuerySystemInformation failed");
                long off = 0;
                while (true)
                {
                    IntPtr p = new IntPtr(buf.ToInt64() + off);
                    if (Marshal.ReadInt64(p, 80) == pid)
                    {
                        int n = Marshal.ReadInt32(p, 4);
                        for (int i = 0; i < n; i++)
                        {
                            int t = 256 + i * ThreadInfoSize;
                            d[Marshal.ReadInt64(p, t + 48)] = (uint)Marshal.ReadInt32(p, t + 64);
                        }
                    }
                    int next = Marshal.ReadInt32(p, 0);
                    if (next == 0) break;
                    off += next;
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
            return d;
        }

        /// Per-thread context switches/s of `pid` over `ms`, with thread
        /// names (GetThreadDescription; same-user processes only).
        public static List<string> ThreadReport(long pid, int ms)
        {
            var a = ThreadSwitches(pid); var sw = Stopwatch.StartNew();
            Thread.Sleep(ms);
            var b = ThreadSwitches(pid); double dt = sw.Elapsed.TotalSeconds;
            var rows = new List<Tuple<double, string>>();
            foreach (var kv in b)
            {
                ulong before; a.TryGetValue(kv.Key, out before);
                double rate = Math.Max(0.0, (double)kv.Value - before) / dt;
                string name = "";
                IntPtr h = OpenThread(0x0800, false, (uint)kv.Key);
                if (h != IntPtr.Zero)
                {
                    IntPtr s;
                    if (GetThreadDescription(h, out s) >= 0 && s != IntPtr.Zero) { name = Marshal.PtrToStringUni(s); LocalFree(s); }
                    CloseHandle(h);
                }
                rows.Add(Tuple.Create(rate, kv.Key + "\t" + rate.ToString("F1", CultureInfo.InvariantCulture) + "\t" + name));
            }
            rows.Sort((x, y) => y.Item1.CompareTo(x.Item1));
            return rows.ConvertAll(r => r.Item2);
        }

        static bool Match(Proc p, string[] names, HashSet<long> pids)
        {
            if (pids.Contains(p.Pid)) return true;
            string n = p.Name.ToLowerInvariant();
            if (n.EndsWith(".exe")) n = n.Substring(0, n.Length - 4);
            foreach (var want in names)
                if (n == want.ToLowerInvariant()) return true;
            return false;
        }

        public const string Header =
            "scenario,tick,elapsed_s,proc,pid,cpu_pct,cpu_tick_pct,cycles_per_s,ws_mib,ws_private_mib,private_mib," +
            "handles,threads,cswitch_per_s,read_ops_s,write_ops_s,other_ops_s,read_kib_s,write_kib_s,other_kib_s," +
            "page_faults_s,cycles_total,cpu_tick_total_ms,cswitch_total";

        /// Sample matching processes every `intervalMs` for `durationSec`
        /// (or until `stopFile` appears), appending rows to `outCsv`.
        public static int Run(string scenario, string[] names, long[] pids, double durationSec,
                              int intervalMs, string outCsv, double tscHz, string stopFile)
        {
            var ci = CultureInfo.InvariantCulture;
            var pidSet = new HashSet<long>(pids ?? new long[0]);
            bool newFile = !File.Exists(outCsv);
            int rows = 0;
            using (var w = new StreamWriter(outCsv, true))
            {
                if (newFile) w.WriteLine(Header);
                var prev = new Dictionary<long, Tuple<Proc, double>>();
                var sw = Stopwatch.StartNew();
                for (long tick = 0; ; tick++)
                {
                    double t = sw.Elapsed.TotalSeconds;
                    foreach (var p in Snapshot())
                    {
                        if (!Match(p, names, pidSet)) continue;
                        Tuple<Proc, double> b;
                        if (prev.TryGetValue(p.Pid, out b) && t > b.Item2)
                        {
                            var q = b.Item1; double dt = t - b.Item2;
                            double cyc = (p.Cycles - q.Cycles) / dt;
                            w.WriteLine(string.Join(",", new string[] {
                                scenario, tick.ToString(ci), t.ToString("F3", ci), p.Name, p.Pid.ToString(ci),
                                (cyc / tscHz * 100).ToString("F3", ci),
                                ((p.CpuTicks100ns - q.CpuTicks100ns) / 1e5 / dt).ToString("F3", ci),
                                cyc.ToString("F0", ci),
                                (p.WorkingSet / 1048576.0).ToString("F2", ci),
                                (p.WorkingSetPrivate / 1048576.0).ToString("F2", ci),
                                (p.PrivateBytes / 1048576.0).ToString("F2", ci),
                                p.Handles.ToString(ci), p.Threads.ToString(ci),
                                (Math.Max(0.0, (double)p.ContextSwitches - q.ContextSwitches) / dt).ToString("F1", ci),
                                ((p.ReadOps - q.ReadOps) / dt).ToString("F1", ci),
                                ((p.WriteOps - q.WriteOps) / dt).ToString("F1", ci),
                                ((p.OtherOps - q.OtherOps) / dt).ToString("F1", ci),
                                ((p.ReadBytes - q.ReadBytes) / 1024.0 / dt).ToString("F1", ci),
                                ((p.WriteBytes - q.WriteBytes) / 1024.0 / dt).ToString("F1", ci),
                                ((p.OtherBytes - q.OtherBytes) / 1024.0 / dt).ToString("F1", ci),
                                (((long)p.PageFaults - q.PageFaults) / dt).ToString("F1", ci),
                                p.Cycles.ToString(ci), (p.CpuTicks100ns / 1e4).ToString("F1", ci),
                                p.ContextSwitches.ToString(ci)
                            }));
                            rows++;
                        }
                        prev[p.Pid] = Tuple.Create(p, t);
                    }
                    w.Flush();
                    if (t >= durationSec) break;
                    if (stopFile != null && File.Exists(stopFile)) break;
                    // Absolute schedule: query cost does not accumulate drift.
                    double nextAt = (tick + 1) * intervalMs / 1000.0;
                    int wait = (int)((nextAt - sw.Elapsed.TotalSeconds) * 1000);
                    if (wait > 0) Thread.Sleep(wait);
                }
            }
            return rows;
        }
    }
}
