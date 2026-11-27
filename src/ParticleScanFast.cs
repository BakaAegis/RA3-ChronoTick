using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;

static partial class Program
{
    const uint PfXmmi64InstructionsAvailable = 10;
    const uint PairCullCall = 0x999012, PairCullEntry = 0x998010, PairCullDecision = 0x99807D;
    const int PairCullCounters = 6, PairCullEmptyManager = PairCullCounters * 4;
    const string PairDispatchArm = "RA3PairDispatchPrefetch", PairDispatchKill = PairDispatchArm + ".kill";
    const string MemoReplayArm = "RA3DispatchMemoReplay", MemoKillMarker = "RA3DispatchMemo.kill";
    const string LocalLanArm = "RA3LocalLanTrial", LocalLanKill = LocalLanArm + ".kill";
    const int PairDispatchCursor = 0x66, PairDispatchConstant = 0x103, PairDispatchBytes = 0x164;
    const uint SleepAuditEntry = 0xA2AE20;
    const int SleepAuditShift = 6, SleepAuditCapacity = 65536, SleepAuditHeader = 8, SleepAuditRow = 16;
    static readonly byte[] SleepAuditStock = { 0x8B, 0x44, 0x24, 4, 0x8B, 0x08, 0x6A, 1,
        0x51, 0xFF, 0x15, 0xEC, 0x70, 0xBC, 0, 0xC3 };
    const uint LimiterStamp = 0xCE2F84, LimiterInitial = 0xCE2F80;
    const uint LimiterPacedStore = 0x629877, LimiterUnpacedStore = 0x629778;
    const int LimiterAuditWords = 9;

    [DllImport("kernel32.dll")]
    static extern bool IsProcessorFeaturePresent(uint feature);
    [DllImport("kernel32.dll")]
    static extern uint GetCurrentThreadId();

    static bool ConsumeTrialArm(string dir, string name, string kill)
    {
        string arm = Path.Combine(dir, name + ".arm");
        if (!File.Exists(arm) || File.Exists(Path.Combine(dir, kill))) return false;
        try
        {
            File.Move(arm, Path.Combine(dir, string.Format("{0}.{1}.{2:yyyyMMddTHHmmssfffZ}.used",
                name, Process.GetCurrentProcess().Id, DateTime.UtcNow)));
            return true;
        }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    static byte[] VerifiedPairDispatchBody(byte[] image, uint dispatch = GridPairDispatchTarget, uint constant = 0xBE91A8)
    {
        var body = image.Skip((int)(dispatch - ImageBase)).Take(PairDispatchBytes).ToArray();
        if (body.Length != PairDispatchBytes || body[PairDispatchBytes - 1] != 0xC3 ||
            !body.Skip(PairDispatchCursor - 5).Take(17).SequenceEqual(new byte[] {
                0x85, 0xF6, 0x8B, 0x56, 0x30, 0x89, 0x95, 0x64, 0xC0, 0, 0, 0x0F, 0x84, 0xEA, 0, 0, 0 }) ||
            !body.Skip(PairDispatchConstant).Take(8).SequenceEqual(
                new byte[] { 0xF3, 0x0F, 0x10, 5 }.Concat(BitConverter.GetBytes(constant))))
            throw new InvalidOperationException("Unexpected stock dispatch cursor, branch or constant.");
        return body;
    }

    static byte[] InlinePairDispatchHint(byte[] stock, bool payload)
    {
        const int insertion = PairDispatchCursor + 6;
        byte[] hint = payload
            ? new byte[] { 0x85, 0xD2, 0x74, 7, 0x0F, 0x18, 0x4A, 0x30, 0x0F, 0x18, 0x0A, 0x85, 0xF6 }
            : new byte[] { 0x85, 0xD2, 0x74, 4, 0x0F, 0x18, 0x4A, 0x30, 0x85, 0xF6 };
        byte[] body = stock.Take(insertion).Concat(hint).Concat(stock.Skip(insertion)).ToArray();
        // The verified body has eleven internal relative branches and no external relative operands.
        foreach (int site in new[] { 0x27, 0x3E, 0x59, 0x6C, 0x78, 0x81, 0x87, 0xBB, 0xF0, 0xFD, 0x157 })
        {
            int opcode = stock[site], prefix = opcode == 0x0F ? 2 : 1;
            bool shortBranch = opcode >= 0x70 && opcode <= 0x7F;
            if (!shortBranch && opcode != 0xE9 && !(prefix == 2 && (stock[site + 1] & 0xF0) == 0x80))
                throw new InvalidDataException("Unexpected relative branch.");
            int end = site + prefix + (shortBranch ? 1 : 4);
            int target = end + (shortBranch ? unchecked((sbyte)stock[site + prefix])
                                            : BitConverter.ToInt32(stock, site + prefix));
            if (target < 0 || target >= stock.Length || target == insertion)
                throw new InvalidDataException("Dispatch branch would escape or bypass the hint.");
            int shiftedSite = site + (site >= insertion ? hint.Length : 0);
            int displacement = target + (target > insertion ? hint.Length : 0) - (shiftedSite + end - site);
            if (shortBranch)
                body[shiftedSite + prefix] = unchecked((byte)checked((sbyte)displacement));
            else
                Array.Copy(BitConverter.GetBytes(displacement), 0, body, shiftedSite + prefix, 4);
        }
        return body;
    }

    static byte[] BuildPairDispatchSelector(uint code, uint state, uint stock, uint candidate)
    {
        var a = new Asm(code);
        a.E(0x9C, 0x83, 0x3D); a.D(state); a.E(1); // Only the explicit on value opts in.
        a.J(0x75, "stock");
        a.E(0xFF, 0x05); a.D(state + 8);
        a.E(0x9D); a.Rel(0xE9, candidate);
        a.L("stock");
        a.E(0xFF, 0x05); a.D(state + 4);
        a.E(0x9D); a.Rel(0xE9, stock);
        return a.Done(0x40);
    }

    static IntPtr InstallPairDispatchPrefetch(byte[] file)
    {
        if (!IsProcessorFeaturePresent(PfXmmi64InstructionsAvailable))
            throw new InvalidOperationException("Pair Dispatch prefetch requires SSE2.");
        var image = MapImage(file);
        var stock = VerifiedPairDispatchBody(image);
        const uint constant = 0xBE91A8, wrapper = 0x999000;
        const int wrapperSize = 0x2C;
        if (CallTarget(image, GridPairDispatchCall) != GridPairDispatchTarget ||
            !stock.SequenceEqual(Read(IntPtr.Zero, GridPairDispatchTarget, stock.Length)) ||
            !image.Skip((int)(wrapper - ImageBase)).Take(wrapperSize).SequenceEqual(Read(IntPtr.Zero, wrapper, wrapperSize)) ||
            !image.Skip((int)(constant - ImageBase)).Take(4).SequenceEqual(Read(IntPtr.Zero, constant, 4)))
            throw new InvalidOperationException("Live Pair Dispatch wrapper/body/constant differs from the verified build.");
        var body = InlinePairDispatchHint(stock, true);
        var state = VirtualAlloc(IntPtr.Zero, (UIntPtr)12, MEM_COMMIT | MEM_RESERVE, 0x04);
        var code = Alloc(IntPtr.Zero, 4096);
        if (state == IntPtr.Zero || code == IntPtr.Zero)
            throw new InvalidOperationException("Could not allocate Pair Dispatch trial.");
        uint va = unchecked((uint)code.ToInt32()), control = unchecked((uint)state.ToInt32());
        Write(IntPtr.Zero, va + 0x40, body);
        Write(IntPtr.Zero, va, BuildPairDispatchSelector(va, control, GridPairDispatchTarget, va + 0x40));
        FlushCode(IntPtr.Zero);
        var call = new Asm(GridPairDispatchCall);
        call.Rel(0xE8, va);
        Write(IntPtr.Zero, GridPairDispatchCall, call.Done(5));
        FlushCode(IntPtr.Zero);
        return state;
    }

    static int RunParticleTrial(string dir, ProcessModule executable, string marker, bool localLan = false)
    {
        string log = Path.Combine(dir, localLan ? LocalLanArm + "." + Process.GetCurrentProcess().Id + ".log" : "RA3ParticleTrial.log");
        try
        {
            if (localLan && !ConsumeTrialArm(dir, LocalLanArm, LocalLanKill)) return 0;
            string mode = localLan ? "gridstridegap" : File.ReadAllText(marker).Trim().ToLowerInvariant();
            bool pairPrefetch = !localLan && ConsumeTrialArm(dir, PairDispatchArm, PairDispatchKill);
            bool replayMemo = !localLan && !pairPrefetch && ConsumeTrialArm(dir, MemoReplayArm, MemoKillMarker);
            bool activeMemo = localLan || replayMemo || (!pairPrefetch && ConsumeTrialArm(dir, "RA3DispatchMemoActive", MemoKillMarker));
            bool guardedMemo = activeMemo || (!pairPrefetch && ConsumeTrialArm(dir, "RA3DispatchMemo", MemoKillMarker));
            if (pairPrefetch) mode = "pairdispatchprefetch";
            else if (replayMemo) mode = "gridmemopositive-replay";
            else if (activeMemo) mode = "gridmemopositive-active";
            else if (guardedMemo) mode = "gridmemopositive-guarded-shadow";
            else if (mode == "gridmemopositive-shadow" || mode == "gridmemopositive-guarded-shadow" ||
                     mode == "gridmemopositive-active" || mode == "gridmemopositive-replay") mode = "gridstridegap";
            bool intervals = mode == "gridintervals";
            bool lifetime = mode == "gridlifetime", shadow = lifetime || mode == "gridshadow";
            var writers = lifetime ? GridLifetimeSites :
                shadow || mode == "gridaudit" ? GridWriterSites : new GridWriterSite[0];
            bool audit = writers.Length != 0;
            bool heads = audit || mode == "gridheads";
            bool early = mode == "gridstrideearlyab";
            bool prefetch = mode == "gridstrideprefetchab";
            bool sleepAudit = mode == "sleepexaudit";
            bool gridMemoShadow = mode == "gridmemoshadow";
            bool gridMemoWitness = mode == "gridmemowitness" || gridMemoShadow;
            bool limiterAudit = mode == "limiteraudit" || gridMemoWitness;
            bool pairCullAudit = mode == "paircullaudit" || sleepAudit || limiterAudit;
            bool steadyGap = mode == "gridstridegap" || guardedMemo || pairCullAudit || pairPrefetch;
            bool gap = steadyGap || mode == "gridstridegapab";
            int alternative = gap ? GridStrideGapVariant : prefetch ? GridStridePrefetchVariant : 0;
            bool gridRepeat = mode == "gridstriderepeat" || gridMemoShadow || guardedMemo;
            var scopeWriters = guardedMemo ? GridMemoWitnessSites.Where(
                site => site.Address != 0x403601 && site.Address != 0x628D7F).ToArray() :
                gridMemoWitness ? GridMemoWitnessSites :
                gridRepeat || mode == "gridstridescopewrites" ? GridLifetimeSites : new GridWriterSite[0];
            int repeatOffset = gridRepeat ? GridRepeatOffset(scopeWriters.Length) : 0;
            bool gridScope = scopeWriters.Length != 0 || mode == "gridstridescope";
            bool gridRate = gridScope || mode == "gridstriderate";
            bool steadyStride = steadyGap || gridRate || mode == "gridstrideearly";
            bool stride = steadyStride || early || alternative != 0 || mode == "gridstrideab";
            if (!intervals && !heads && !stride && mode != "fast" && mode != "stock" && mode != "grid" && mode != "gridpair" && mode != "gridcalls" && mode != "gridquad")
                throw new InvalidOperationException("Unrecognized particle trial mode.");
            var bytes = File.ReadAllBytes(executable.FileName);
            var build = FindRa3Build(executable.FileName, bytes);
            if (build == null || build.Name != "trainer-compatible" || executable.BaseAddress.ToInt64() != ImageBase)
                throw new InvalidOperationException("Unsupported executable for the particle trial.");
            string basename = Path.Combine(dir, string.Format("RA3ParticleTrial.{0}.{1:yyyyMMddTHHmmssfffZ}.{2}",
                Process.GetCurrentProcess().Id, DateTime.UtcNow, mode));
            var capture = IntPtr.Zero;
            var strideControl = IntPtr.Zero;
            var rateCounters = IntPtr.Zero;
            var pairCounters = IntPtr.Zero;
            var sleepCounters = IntPtr.Zero;
            var limiterCounters = IntPtr.Zero;
            var dispatchControl = IntPtr.Zero;
            string memoKill = guardedMemo ? Path.Combine(dir, localLan ? LocalLanKill : MemoKillMarker) : null;
            File.WriteAllText(log, "Trial preparing: " + basename + "\r\n");
            // Install at startup only, before any engine thread can execute the call site.
            if (pairPrefetch) dispatchControl = InstallPairDispatchPrefetch(bytes);
            if (intervals)
            {
                var state = InstallGridIntervals(bytes);
                File.AppendAllText(log, "Active: gridintervals, stock query and pacing.\r\n"
                    + "Stop marker: " + basename + ".stop\r\n"
                    + "Output: " + basename + ".gridintervals.csv\r\n"
                    + "QPC frequency: " + Stopwatch.Frequency + " Hz.\r\n");
                new Thread(() => {
                    try { CollectGridIntervals(basename, log, state); }
                    catch (Exception e) { File.AppendAllText(log, "Grid interval capture failed: " + e.Message + "\r\n"); }
                }) { IsBackground = true }.Start();
                return 0;
            }
            if (mode == "fast")
            {
                if (!ParticleScanStock.SequenceEqual(Read(IntPtr.Zero, ParticleScan, ParticleScanStock.Length)))
                    throw new InvalidOperationException("Live particle scan differs from the verified build.");
                const int writerLength = 0x8B;
                if (!MapImage(bytes).Skip((int)(ParticleVertexWriter - ImageBase)).Take(writerLength)
                        .SequenceEqual(Read(IntPtr.Zero, ParticleVertexWriter, writerLength)))
                    throw new InvalidOperationException("Live vertex writer differs from the verified build.");
                var code = Alloc(IntPtr.Zero, 4096);
                if (code == IntPtr.Zero) throw new InvalidOperationException("Could not allocate scan code.");
                uint va = unchecked((uint)code.ToInt32());
                Write(IntPtr.Zero, va, BuildParticleScanFast(va, ParticleScanEnd, ParticleVertexWriter, true));
                var jump = new Asm(ParticleScan);
                jump.Rel(0xE9, va);
                jump.E(0x90);
                FlushCode(IntPtr.Zero);
                Write(IntPtr.Zero, ParticleScan, jump.Done(6));
                FlushCode(IntPtr.Zero);
            }
            else if (stride)
            {
                if (prefetch && !IsProcessorFeaturePresent(PfXmmi64InstructionsAvailable))
                    throw new InvalidOperationException("Grid prefetch trial requires SSE2.");
                int rateBytes = guardedMemo ? repeatOffset + (activeMemo ? GridMemoActiveBytes : GridMemoStateBytes) :
                    gridRepeat ? repeatOffset + GridRepeatHeader +
                    (gridMemoShadow ? GridMemoShadowSlots : GridRepeatSlots) * GridRepeatEntrySize :
                    scopeWriters.Length != 0 ? GridScopeWriterStats + GridScopeWriterSize * scopeWriters.Length :
                    gridScope ? 24 : gridRate ? 8 : 0;
                strideControl = VirtualAlloc(IntPtr.Zero, (UIntPtr)(4 + rateBytes),
                    MEM_COMMIT | MEM_RESERVE, 0x04);
                if (strideControl == IntPtr.Zero) throw new InvalidOperationException("Could not allocate trial selector.");
                if (gridRate) rateCounters = IntPtr.Add(strideControl, 4);
                // The drop-in proxy invokes this synchronously from the executable entry point.
                uint pathReader = guardedMemo ? ProbeWin32("ReadProcessMemory") : 0;
                if (guardedMemo) Marshal.WriteInt32(rateCounters, repeatOffset + GridMemoMainTid,
                    unchecked((int)GetCurrentThreadId()));
                if (gridRepeat && !guardedMemo) Marshal.WriteInt32(rateCounters, repeatOffset + GridRepeatArmed, 1);
                if (!localLan)
                {
                    if (steadyGap) Marshal.WriteInt32(strideControl, GridStrideGapVariant);
                    else if (steadyStride || alternative != 0) Marshal.WriteInt32(strideControl, 2);
                }
                uint site = InstallGridStrideTrial(bytes, strideControl, prefetch,
                    gridRepeat ? unchecked((uint)rateCounters.ToInt32()) : 0, gap, repeatOffset, guardedMemo,
                    guardedMemo, activeMemo);
                if (gridRate)
                {
                    InstallGridRateCounters(bytes, rateCounters, gridScope, scopeWriters,
                        guardedMemo ? repeatOffset : 0, pathReader, replayMemo);
                }
                if (guardedMemo)
                {
                    uint scope = unchecked((uint)rateCounters.ToInt32());
                    InstallGridIntervals(bytes, scope, scope + (uint)repeatOffset, qualifiedMemo: true);
                    if (!localLan && !replayMemo && !File.Exists(memoKill) &&
                        Marshal.ReadInt32(rateCounters, repeatOffset + GridMemoFuseReasons) == 0)
                        Marshal.WriteInt32(rateCounters, repeatOffset + GridRepeatArmed, 1);
                }
                File.AppendAllText(log, string.Format("Grid stride code base: 0x{0:X8}\r\n", site));
                if (pairCullAudit)
                    pairCounters = InstallPairCullAudit(bytes);
                if (sleepAudit)
                    sleepCounters = InstallSleepAudit(bytes);
                if (limiterAudit)
                    limiterCounters = InstallLimiterAudit(bytes);
            }
            else if (heads || mode == "grid" || mode == "gridpair" || mode == "gridcalls" || mode == "gridquad")
            {
                if (heads || mode == "gridcalls")
                {
                    int bytesNeeded = audit ? GridAuditBytes(writers.Length) : GridCallHeader + GridCallCapacity * (heads ? GridHeadRecord : GridCallRecord);
                    capture = VirtualAlloc(IntPtr.Zero, (UIntPtr)bytesNeeded,
                        MEM_COMMIT | MEM_RESERVE, 0x04);
                    if (capture == IntPtr.Zero) throw new InvalidOperationException("Could not allocate grid call capture.");
                }
                uint site = heads ? InstallGridHeadProbe(bytes, capture, writers, shadow, continuousWriters: lifetime) :
                    InstallGridQueryFast(bytes, mode != "grid", capture, mode == "gridquad");
                File.AppendAllText(log, string.Format("Grid code base: 0x{0:X8}\r\n", site));
            }

            if (localLan || replayMemo)
            {
                IntPtr memo = IntPtr.Add(rateCounters, repeatOffset);
                if (!localLan)
                    File.AppendAllText(log, "Active: multi-gap and guarded Active Positive Memo, local replay only for memo, stock pacing.\r\n"
                        + "Memo kill marker: " + memoKill + "\r\n");
                Marshal.WriteInt32(memo, GridMemoPhase, 1);
                if (File.Exists(memoKill) || Marshal.ReadInt32(memo, GridMemoFuseReasons) != 0) return 0;
                Marshal.WriteInt32(memo, GridRepeatArmed, 1);
                if (localLan) Marshal.WriteInt32(strideControl, GridStrideGapVariant);
                try
                {
                    new Thread(() => MonitorTrialMemo(memo, memoKill, log, localLan ? strideControl : IntPtr.Zero))
                        { IsBackground = true }.Start();
                    if (localLan)
                        File.AppendAllText(log, "Armed: Multi-gap + Active Positive Memo; stock pacing and native sync.\r\n"
                            + "Kill marker: " + memoKill + "\r\n");
                }
                catch
                {
                    DisarmMonitoredMemo(memo, localLan ? strideControl : IntPtr.Zero);
                    throw;
                }
                return 0;
            }

            File.AppendAllText(log, "Active: " + mode + ", stock pacing.\r\n"
                + "Stop marker: " + basename + ".stop\r\n"
                + "Output: " + basename + (pairPrefetch ? ".dispatch.csv\r\n" :
                    stride && !steadyStride ? ".stride.csv\r\n" : ".logic.csv\r\n")
                + (gridRate ? "Grid rate counters: " + basename + ".gridrate.csv\r\n" : "")
                + (guardedMemo ? "Memo kill marker: " + memoKill + "\r\n" : "")
                + (guardedMemo ? "Memo trial: load the benchmark twice in this process; hold the same camera. "
                                 + "Capture ends after both frame windows or a fuse.\r\n" : "")
                + (pairPrefetch ? "Pair Dispatch trial: load the benchmark twice in this process; hold the same camera. "
                    + "Kill marker: " + Path.Combine(dir, PairDispatchKill) + "\r\n" : "")
                + (pairCullAudit ? "Pair cleanup counters: " + basename + ".paircull.csv\r\n" : "")
                + (sleepAudit ? "SleepEx callers: " + basename + ".sleepex.csv\r\n" : "")
                + (limiterAudit ? "Frame limiter: " + basename + ".limiter.csv\r\n" : "")
                + (capture == IntPtr.Zero ? "" : "Grid capture: " + basename + (heads ? ".gridheads.csv\r\n" : ".gridcalls.csv\r\n"))
                + (audit ? "Audit windows and writes: " + basename + ".windows.csv / .writes.csv\r\n" : "")
                + "QPC frequency: " + Stopwatch.Frequency + " Hz.\r\n");
            new Thread(() => {
                try
                {
                    if (pairPrefetch) CollectPairDispatchTrial(basename, log, dispatchControl, Path.Combine(dir, PairDispatchKill));
                    else if (stride && !steadyStride) CollectGridStrideTrial(basename, log, strideControl, early, alternative);
                    else CollectParticleTrial(basename, log, rateCounters, gridScope, scopeWriters, repeatOffset,
                        pairCounters, sleepCounters, limiterCounters, memoKill, activeMemo);
                }
                catch (Exception e) { try { File.AppendAllText(log, "Capture failed: " + e.Message + "\r\n"); } catch { } }
                finally
                {
                    if (gridRepeat) Marshal.WriteInt32(rateCounters, repeatOffset + GridRepeatArmed, 0);
                    if (sleepCounters != IntPtr.Zero) Marshal.WriteInt32(sleepCounters, 0);
                }
            }) { IsBackground = true }.Start();
            if (capture != IntPtr.Zero)
                new Thread(() => {
                    try { CollectGridCalls(capture, basename, heads, writers, continuousWriters: lifetime); }
                    catch (Exception e) { try { File.AppendAllText(log, "Grid call capture failed: " + e.Message + "\r\n"); } catch { } }
                }) { IsBackground = true }.Start();
        }
        catch (Exception e)
        {
            try { File.AppendAllText(log, "Trial setup issue: " + e.Message + "\r\n"); } catch { }
        }
        return 0;
    }

    static void DisarmMonitoredMemo(IntPtr memo, IntPtr stride)
    {
        Marshal.WriteInt32(memo, GridRepeatArmed, 0);
        if (stride != IntPtr.Zero) Marshal.WriteInt32(stride, 0);
    }

    static void MonitorTrialMemo(IntPtr memo, string kill, string log, IntPtr stride)
    {
        string label = stride == IntPtr.Zero ? "Replay memo" : "LAN memo";
        try
        {
            uint previousScopes = 0, previousHits = 0, previousCanaries = 0;
            long lastReport = 0;
            while (true)
            {
                bool killed = File.Exists(kill);
                uint fuse = unchecked((uint)Marshal.ReadInt32(memo, GridMemoFuseReasons));
                bool disarmed = Marshal.ReadInt32(memo, GridRepeatArmed) == 0;
                if (killed || fuse != 0 || disarmed) DisarmMonitoredMemo(memo, stride);
                uint scopes = unchecked((uint)Marshal.ReadInt32(memo, GridMemoQualifiedScopes));
                uint hits = unchecked((uint)Marshal.ReadInt32(memo, GridMemoActiveHits));
                uint canaries = unchecked((uint)Marshal.ReadInt32(memo, GridMemoActiveVerified));
                long now = Stopwatch.GetTimestamp();
                if (killed || fuse != 0 || disarmed ||
                    ((scopes != previousScopes || hits != previousHits || canaries != previousCanaries) &&
                     (lastReport == 0 || now - lastReport >= 5 * Stopwatch.Frequency ||
                      (previousHits == 0 && hits != 0))))
                {
                    File.AppendAllText(log, string.Format("{0}: scopes={1} bypasses={2} canaries={3} fuse=0x{4:X} killed={5} armed={6}\r\n",
                        label, scopes, hits, canaries, fuse, killed, !killed && !disarmed && fuse == 0));
                    previousScopes = scopes;
                    previousHits = hits;
                    previousCanaries = canaries;
                    lastReport = now;
                }
                if (killed || fuse != 0 || disarmed) break;
                Thread.Sleep(100);
            }
        }
        catch (Exception e)
        {
            try { File.AppendAllText(log, label + " monitor failed: " + e.Message + "\r\n"); } catch { }
        }
        finally { DisarmMonitoredMemo(memo, stride); }
    }

    static void CollectGridIntervals(string basename, string log, IntPtr state)
    {
        var process = GetCurrentProcess();
        var word = new byte[4];
        var row = new int[GridIntervalHeader / 4 + GridIntervalWords * GridIntervalSiteCount];
        string marker = basename + ".stop";
        long qpcStart = Stopwatch.GetTimestamp(), firstAdvance = 0;
        LogicProbeSample previous = default(LogicProbeSample);
        int samples = 0;
        bool stopped;
        using (var output = new StreamWriter(basename + ".gridintervals.csv"))
        {
            output.Write("qpc,logic_instance,logic_frame,dispatch_active,writers_active");
            for (int i = 0; i < GridIntervalSiteCount; i++)
                output.Write(",site_{0:X6}_enter,site_{0:X6}_exit,site_{0:X6}_opposite,site_{0:X6}_tid,site_{0:X6}_other", GridIntervalAddress(i));
            output.WriteLine();
            output.Flush();
            do
            {
                LogicProbeSample sample;
                bool read = TryReadLogicProbeSample(process, word, out sample);
                if (read && firstAdvance == 0 && sample.Instance == previous.Instance && sample.Frame > previous.Frame)
                    firstAdvance = sample.Qpc;
                if (read) previous = sample;
                long now = Stopwatch.GetTimestamp();
                Marshal.Copy(state, row, 0, row.Length);
                output.Write("{0},{1},{2}", now, sample.Instance, sample.Frame);
                foreach (int item in row) output.Write(",{0}", unchecked((uint)item));
                output.WriteLine();
                if (++samples % 10 == 0) output.Flush();
                stopped = File.Exists(marker);
                if (stopped || now - (firstAdvance == 0 ? qpcStart : firstAdvance) >=
                    (firstAdvance == 0 ? 300 : 150) * Stopwatch.Frequency) break;
                Thread.Sleep(100);
            } while (true);
        }
        File.AppendAllText(log, "Grid interval capture complete: " + samples + " rows, "
            + (stopped ? "stop marker" : firstAdvance == 0 ? "startup deadline" : "play deadline") + ".\r\n");
    }

    static void CollectGridStrideTrial(string basename, string log, IntPtr control, bool early, int alternative)
    {
        var process = GetCurrentProcess();
        var word = new byte[4];
        var previous = default(LogicProbeSample);
        var variants = alternative != 0 ? new[] { 2, alternative, alternative, 2 } :
            early ? new[] { 1, 2, 2, 1 } : new[] { 0, 1, 1, 0 };
        int restore = alternative != 0 ? 2 : 0;
        long started = 0, phaseStart = 0;
        int phase = -1;
        string result = "stopped before all four windows completed";
        try
        {
            using (var output = new StreamWriter(basename + ".stride.csv"))
            {
                output.WriteLine("qpc,logic_instance,logic_frame,window,variant,phase_qpc,frequency");
                output.Flush();
                for (int i = 0; i < LogicCapacity && !File.Exists(basename + ".stop"); i++)
                {
                    LogicProbeSample sample;
                    bool read = TryReadLogicProbeSample(process, word, out sample);
                    bool continuous = read && sample.Instance == previous.Instance && sample.Frame >= previous.Frame
                        && (sample.Frame <= previous.Frame + 4 ||
                            (sample.Frame - previous.Frame) * Stopwatch.Frequency <=
                            120 * (sample.Qpc - previous.Qpc));
                    if (!continuous)
                    {
                        if (phase >= 0) { result = "logic instance or frame discontinuity"; break; }
                        started = 0;
                    }
                    if (read)
                    {
                        if (started == 0 && continuous && sample.Frame > previous.Frame)
                            started = sample.Qpc;
                        previous = sample;
                        if (started != 0 && sample.Qpc - started >= 20 * Stopwatch.Frequency &&
                            (phase < 0 || sample.Qpc - phaseStart >= 20 * Stopwatch.Frequency))
                        {
                            if (++phase == variants.Length) { result = "complete"; break; }
                            Marshal.WriteInt32(control, variants[phase]);
                            phaseStart = Stopwatch.GetTimestamp();
                            // The existing sample predates the switch. Do not assign it to the new window.
                            Thread.Sleep(100);
                            continue;
                        }
                        if (phase >= 0)
                            output.WriteLine("{0},{1},{2},{3},{4},{5},{6}", sample.Qpc, sample.Instance,
                                sample.Frame, phase, variants[phase], phaseStart, Stopwatch.Frequency);
                        if (i % 10 == 0) output.Flush();
                    }
                    else previous = default(LogicProbeSample);
                    Thread.Sleep(100);
                }
            }
        }
        finally { Marshal.WriteInt32(control, restore); }
        File.AppendAllText(log, "Grid stride A/B: " + result +
            (restore == 2 ? ". Returned to stride + early loop.\r\n" : ". Returned to stock loop.\r\n"));
    }

    static void CollectParticleTrial(string basename, string log, IntPtr rateCounters, bool gridScope, GridWriterSite[] scopeWriters,
        int repeatOffset, IntPtr pairCounters, IntPtr sleepCounters, IntPtr limiterCounters, string memoKill = null,
        bool activeMemo = false)
    {
        var process = GetCurrentProcess();
        var word = new byte[4];
        int samples = 0;
        var window = sleepCounters == IntPtr.Zero && limiterCounters == IntPtr.Zero
            ? null : new TimedTrialWindow(sleepCounters);
        var limiterRow = limiterCounters == IntPtr.Zero ? null : new int[LimiterAuditWords];
        var memoWindow = memoKill == null ? null : new MemoShadowWindow(activeMemo);
        using (var output = new StreamWriter(basename + ".logic.csv"))
        using (var rate = rateCounters == IntPtr.Zero ? null : new StreamWriter(basename + ".gridrate.csv"))
        using (var pair = pairCounters == IntPtr.Zero ? null : new StreamWriter(basename + ".paircull.csv"))
        using (var limiter = limiterRow == null ? null : new StreamWriter(basename + ".limiter.csv"))
        {
            output.WriteLine("qpc,logic_instance,logic_frame");
            output.Flush();
            if (pair != null)
            {
                pair.WriteLine("qpc,logic_instance,logic_frame,sweeps,empty_sweeps,decisions,empty_entry_decisions,first_tid,foreign_sweeps");
                pair.Flush();
            }
            if (limiter != null)
                limiter.WriteLine("qpc,logic_instance,logic_frame,paced,waited,target_ms,wait_ms,initial_ms,unpaced,tid,foreign");
            if (rate != null)
            {
                rate.Write("qpc,logic_instance,logic_frame,polygon_calls,ai_compare_calls");
                if (gridScope) rate.Write(",scoped_compares,scope_entries,scope_busy");
                if (scopeWriters.Length != 0 && memoKill == null)
                {
                    rate.Write(",scoped_writes,dirty_scopes,dirty_compare_scopes");
                    foreach (var writer in scopeWriters)
                        rate.Write(",write_{0:X6}_outside,write_{0:X6}_owner,write_{0:X6}_foreign", writer.Address);
                }
                if (repeatOffset != 0)
                    rate.Write(",repeat_lookups,repeat_hits,repeat_mismatches,repeat_positive_agreements,repeat_scopes" +
                               ",repeat_node_visits,repeat_agreed_node_visits,repeat_positive_node_visits");
                if (memoWindow != null)
                    rate.Write(",memo_armed,memo_epoch_rejected,memo_active_writers,memo_writer_epoch" +
                               ",memo_trial_phase,memo_main_tid,memo_fuse_reasons,memo_qualified_scopes");
                if (activeMemo) rate.Write(",memo_active_hits,memo_active_verified");
                rate.WriteLine();
                rate.Flush();
            }
            while (samples < LogicCapacity && !File.Exists(basename + ".stop"))
            {
                if (memoKill != null && File.Exists(memoKill))
                    Marshal.WriteInt32(rateCounters, repeatOffset + GridRepeatArmed, 0);
                LogicProbeSample sample;
                if (TryReadLogicProbeSample(process, word, out sample))
                {
                    bool memoFinish = false;
                    if (memoWindow != null)
                    {
                        bool armed = Marshal.ReadInt32(rateCounters, repeatOffset + GridRepeatArmed) != 0;
                        int previousPhase = memoWindow.Phase;
                        memoFinish = memoWindow.Update(sample, armed);
                        Marshal.WriteInt32(rateCounters, repeatOffset + GridMemoPhase, memoWindow.Shadow ? 1 : 0);
                        if (previousPhase == 1 && memoWindow.Phase != 1 && memoWindow.Result == null)
                            File.AppendAllText(log, "Memo off window captured; reload the same save and camera.\r\n");
                    }
                    WriteLogicProbeSample(output, sample);
                    if (limiter != null)
                        WriteLimiterAuditSample(limiter, limiterCounters, limiterRow, sample);
                    if (pair != null)
                    {
                        pair.Write("{0},{1},{2}", sample.Qpc, sample.Instance, sample.Frame);
                        for (int i = 0; i < PairCullCounters; i++)
                            pair.Write(",{0}", unchecked((uint)Marshal.ReadInt32(pairCounters, i * 4)));
                        pair.WriteLine();
                    }
                    if (rate != null)
                    {
                        rate.Write("{0},{1},{2},{3},{4}", sample.Qpc, sample.Instance, sample.Frame,
                            unchecked((uint)Marshal.ReadInt32(rateCounters)),
                            unchecked((uint)Marshal.ReadInt32(rateCounters, 4)));
                        if (gridScope)
                            rate.Write(",{0},{1},{2}", unchecked((uint)Marshal.ReadInt32(rateCounters, 12)),
                                unchecked((uint)Marshal.ReadInt32(rateCounters, 16)),
                                unchecked((uint)Marshal.ReadInt32(rateCounters, 20)));
                        if (scopeWriters.Length != 0 && memoKill == null)
                        {
                            for (int offset = GridScopeWrites; offset <= GridScopeDirtyQueries; offset += 4)
                                rate.Write(",{0}", unchecked((uint)Marshal.ReadInt32(rateCounters, offset)));
                            for (int offset = GridScopeWriterStats;
                                 offset < GridScopeWriterStats + GridScopeWriterSize * scopeWriters.Length; offset += 4)
                                rate.Write(",{0}", unchecked((uint)Marshal.ReadInt32(rateCounters, offset)));
                        }
                        if (repeatOffset != 0)
                            for (int offset = repeatOffset; offset < repeatOffset + GridRepeatCounters * 4; offset += 4)
                                rate.Write(",{0}", unchecked((uint)Marshal.ReadInt32(rateCounters, offset)));
                        if (memoWindow != null)
                        {
                            for (int offset = GridRepeatArmed; offset <= GridMemoWriters; offset += 4)
                                rate.Write(",{0}", unchecked((uint)Marshal.ReadInt32(rateCounters, repeatOffset + offset)));
                            rate.Write(",{0}", unchecked((uint)Marshal.ReadInt32(rateCounters, GridScopeWrites)));
                            rate.Write(",{0},{1},{2},{3}", memoWindow.RowPhase,
                                unchecked((uint)Marshal.ReadInt32(rateCounters, repeatOffset + GridMemoMainTid)),
                                unchecked((uint)Marshal.ReadInt32(rateCounters, repeatOffset + GridMemoFuseReasons)),
                                unchecked((uint)Marshal.ReadInt32(rateCounters, repeatOffset + GridMemoQualifiedScopes)));
                            if (activeMemo)
                                rate.Write(",{0},{1}",
                                    unchecked((uint)Marshal.ReadInt32(rateCounters, repeatOffset + GridMemoActiveHits)),
                                    unchecked((uint)Marshal.ReadInt32(rateCounters, repeatOffset + GridMemoActiveVerified)));
                        }
                        rate.WriteLine();
                    }
                    if (++samples % 20 == 0)
                    {
                        output.Flush();
                        if (rate != null) rate.Flush();
                        if (pair != null) pair.Flush();
                        if (limiter != null) limiter.Flush();
                    }
                    if (window != null && window.Update(sample))
                        break;
                    if (memoFinish) break;
                }
                Thread.Sleep(100);
            }
        }
        if (window != null) window.Disarm();
        if (memoWindow != null)
            File.AppendAllText(log, "Memo trial: " + (memoWindow.Result ?? "incomplete; no matched comparison") + ".\r\n");
        File.AppendAllText(log, "Exported " + samples + " logic samples.\r\n");
        if (sleepCounters != IntPtr.Zero) window.ExportSleep(basename, log);
        if (limiterCounters != IntPtr.Zero) window.LogLimiter(log);
    }

    static void CollectPairDispatchTrial(string basename, string log, IntPtr control, string kill)
    {
        var window = new MemoShadowWindow("prefetch");
        var process = GetCurrentProcess();
        var word = new byte[4];
        try
        {
            using (var output = new StreamWriter(basename + ".dispatch.csv"))
            {
                output.WriteLine("qpc,logic_instance,logic_frame,phase,selector,stock_sweeps,prefetch_sweeps");
                output.Flush();
                for (int polls = 0; polls < LogicCapacity && !File.Exists(basename + ".stop") && !File.Exists(kill); polls++)
                {
                    LogicProbeSample sample;
                    if (TryReadLogicProbeSample(process, word, out sample))
                    {
                        int priorPhase = window.Phase, selector = Marshal.ReadInt32(control);
                        bool finished = window.Update(sample, true);
                        output.WriteLine("{0},{1},{2},{3},{4},{5},{6}", sample.Qpc, sample.Instance, sample.Frame,
                            window.RowPhase, selector, unchecked((uint)Marshal.ReadInt32(control, 4)),
                            unchecked((uint)Marshal.ReadInt32(control, 8)));
                        int next = window.Shadow ? 1 : 0;
                        if (next != selector) Marshal.WriteInt32(control, next);
                        if (priorPhase == 1 && window.Phase == 2 && window.Result == null)
                        {
                            output.Flush();
                            File.AppendAllText(log, "Pair Dispatch off window captured; reload the same save and camera.\r\n");
                        }
                        if (polls % 20 == 0) output.Flush();
                        if (finished) break;
                    }
                    Thread.Sleep(100);
                }
            }
        }
        finally { Marshal.WriteInt32(control, 0); }
        File.AppendAllText(log, "Pair Dispatch trial: " + (window.Result ?? "interrupted; no matched comparison")
            + ". Selector returned to stock.\r\n");
    }

    sealed class MemoShadowWindow
    {
        const uint Prepare = 31647, First = 31661, Last = 31853;
        LogicProbeSample previous;
        long advancedAt;
        bool hasFirst;
        readonly string candidate;
        public MemoShadowWindow(bool active = false) : this(active ? "active" : "shadow") { }
        public MemoShadowWindow(string candidate) { this.candidate = candidate; }
        public int Phase { get; private set; }
        public int RowPhase { get; private set; }
        public string Result { get; private set; }
        public bool Shadow { get { return Result == null && Phase == 3; } }

        public bool Update(LogicProbeSample sample, bool armed)
        {
            RowPhase = 0;
            if (!armed) return Finish("fused or killed; no qualified comparison");
            bool reset = previous.Qpc != 0 &&
                (previous.Instance != sample.Instance || sample.Frame < previous.Frame);
            if (reset && (Phase == 1 || Phase == 3)) return Finish("save changed inside a capture window");
            if (reset || sample.Frame != previous.Frame) advancedAt = sample.Qpc;
            previous = sample;

            if (Phase == 0 && sample.Frame >= Prepare && sample.Frame <= First) Phase = 1;
            if (Phase == 2 && reset) Phase = 4;
            if (Phase == 4 && sample.Frame >= Prepare && sample.Frame < First) Phase = 3;
            if (Phase == 4 && sample.Frame >= First) return Finish(candidate + " window start missed");
            if (Phase != 1 && Phase != 3) return false;
            if (sample.Qpc - advancedAt > 3 * Stopwatch.Frequency)
                return Finish("tick stopped inside a capture window");
            if (sample.Frame > Last) return Finish("capture window endpoint missed");
            if (sample.Frame < First) return false;
            if (sample.Frame == First) hasFirst = true;
            if (!hasFirst) return Finish("capture window start missed");
            RowPhase = Phase == 1 ? 1 : 2;
            if (sample.Frame != Last) return false;
            if (Phase == 3) return Finish("matched off and " + candidate + " windows captured");
            Phase = 2;
            hasFirst = false;
            return false;
        }

        bool Finish(string result)
        {
            Result = result;
            return true;
        }
    }

    sealed class TimedTrialWindow
    {
        readonly IntPtr data;
        LogicProbeSample previous, start, end;
        long firstAdvance, lastAdvance;
        bool complete;

        public TimedTrialWindow(IntPtr data) { this.data = data; }

        public bool Update(LogicProbeSample sample)
        {
            bool sameRun = sample.Instance == previous.Instance && sample.Frame >= previous.Frame &&
                sample.Frame - previous.Frame <= Math.Max(4, 120 * (sample.Qpc - previous.Qpc) / Stopwatch.Frequency);
            bool advanced = sameRun && sample.Frame > previous.Frame;
            previous = sample;
            if (start.Qpc != 0)
            {
                end = sample;
                if (!sameRun || sample.Qpc - lastAdvance > 2 * Stopwatch.Frequency)
                    return true;
                if (advanced) lastAdvance = sample.Qpc;
                complete = sample.Qpc - start.Qpc >= 35 * Stopwatch.Frequency;
                return complete;
            }
            if (!sameRun || sample.Qpc - lastAdvance > 2 * Stopwatch.Frequency)
                firstAdvance = 0;
            if (!advanced) return false;
            lastAdvance = sample.Qpc;
            if (firstAdvance == 0) firstAdvance = sample.Qpc;
            if (sample.Qpc - firstAdvance < 10 * Stopwatch.Frequency) return false;
            start = end = sample;
            if (data != IntPtr.Zero) Marshal.WriteInt32(data, 1);
            return false;
        }

        public void Disarm()
        {
            if (data != IntPtr.Zero) Marshal.WriteInt32(data, 0);
        }

        public void LogLimiter(string log)
        {
            File.AppendAllText(log, string.Format(
                "Frame limiter audit {0}: QPC {1}-{2}, frames {3}-{4}.\r\n",
                complete ? "complete" : "interrupted", start.Qpc, end.Qpc, start.Frame, end.Frame));
        }

        public void ExportSleep(string basename, string log)
        {
            if (start.Qpc == 0)
            {
                File.AppendAllText(log, "SleepEx audit did not reach steady play.\r\n");
                return;
            }
            // Disarming allows an invocation already past the gate to finish publishing its row.
            Thread.Sleep(100);
            uint calls = unchecked((uint)Marshal.ReadInt32(data, 4));
            uint blocks = Math.Min((uint)SleepAuditCapacity,
                (uint)(((ulong)calls + (1 << SleepAuditShift) - 1) >> SleepAuditShift));
            uint exported = 0;
            using (var output = new StreamWriter(basename + ".sleepex.csv"))
            {
                output.WriteLine("ticket,tid,return_address,timeout_ms");
                for (int i = 0; i < blocks; i++)
                {
                    int row = SleepAuditHeader + i * SleepAuditRow;
                    uint tid = unchecked((uint)Marshal.ReadInt32(data, row + 12));
                    if (tid == 0) continue;
                    output.WriteLine("{0},{1},0x{2:X8},{3}", unchecked((uint)Marshal.ReadInt32(data, row)),
                        tid, unchecked((uint)Marshal.ReadInt32(data, row + 4)),
                        unchecked((uint)Marshal.ReadInt32(data, row + 8)));
                    exported++;
                }
            }
            File.AppendAllText(log, string.Format(
                "SleepEx audit {0}: QPC {1}-{2}, frames {3}-{4}, calls {5}, records {6}, overflow={7}.\r\n",
                complete ? "complete" : "interrupted", start.Qpc, end.Qpc, start.Frame, end.Frame,
                calls, exported, calls > (SleepAuditCapacity << SleepAuditShift)));
        }
    }

    static void WriteLimiterAuditSample(StreamWriter output, IntPtr data, int[] row, LogicProbeSample sample)
    {
        int sequence = Marshal.ReadInt32(data);
        if ((sequence & 1) != 0) return;
        Thread.MemoryBarrier();
        Marshal.Copy(data, row, 0, row.Length);
        Thread.MemoryBarrier();
        if (Marshal.ReadInt32(data) != sequence) return;
        output.Write("{0},{1},{2}", sample.Qpc, sample.Instance, sample.Frame);
        for (int i = 1; i < row.Length; ++i)
            output.Write(",{0}", unchecked((uint)row[i]));
        output.WriteLine();
    }

    static byte[] LimiterStockStore(bool paced, uint stamp)
    {
        var a = new Asm(0);
        if (paced) a.E(0x89, 0x0D);
        else a.E(0xA3);
        a.D(stamp);
        return a.Done(paced ? 6 : 5);
    }

    static IntPtr InstallLimiterAudit(byte[] file)
    {
        var image = MapImage(file);
        var sites = new[] { LimiterPacedStore, LimiterUnpacedStore };
        var stores = new[] { LimiterStockStore(true, LimiterStamp), LimiterStockStore(false, LimiterStamp) };
        RequireStockBytes(IntPtr.Zero, image, 0x6297E0, (int)(LimiterPacedStore + 6 - 0x6297E0));
        RequireStockBytes(IntPtr.Zero, image, 0x62975D, (int)(LimiterUnpacedStore + 5 - 0x62975D));
        if (!MatchLimiterAuditSites(image))
            throw new InvalidOperationException("Frame limiter audit clock signatures differ.");
        var data = VirtualAlloc(IntPtr.Zero, (UIntPtr)(LimiterAuditWords * 4), MEM_COMMIT | MEM_RESERVE, 0x04);
        var code = Alloc(IntPtr.Zero, 4096);
        if (data == IntPtr.Zero || code == IntPtr.Zero)
            throw new InvalidOperationException("Could not allocate frame limiter audit.");
        uint va = unchecked((uint)code.ToInt32()), state = unchecked((uint)data.ToInt32());
        for (int i = 0; i < sites.Length; ++i)
        {
            uint stub = va + (uint)(0x100 * i);
            Write(IntPtr.Zero, stub, BuildLimiterAudit(stub, sites[i] + (uint)stores[i].Length,
                state, LimiterStamp, LimiterInitial, i == 0));
        }
        FlushCode(IntPtr.Zero);
        try
        {
            for (int i = 0; i < sites.Length; ++i)
            {
                var jump = new Asm(sites[i]);
                jump.Rel(0xE9, va + (uint)(0x100 * i));
                if (i == 0) jump.E(0x90);
                Write(IntPtr.Zero, sites[i], jump.Done(stores[i].Length));
            }
        }
        catch
        {
            for (int i = 0; i < sites.Length; ++i)
                Write(IntPtr.Zero, sites[i], stores[i]);
            throw;
        }
        finally { FlushCode(IntPtr.Zero); }
        return data;
    }

    static bool MatchLimiterAuditSites(byte[] image)
    {
        return LimiterStockStore(true, LimiterStamp).SequenceEqual(
            image.Skip((int)(LimiterPacedStore - ImageBase)).Take(6)) &&
            LimiterStockStore(false, LimiterStamp).SequenceEqual(
                image.Skip((int)(LimiterUnpacedStore - ImageBase)).Take(5));
    }

    static byte[] BuildLimiterAudit(uint code, uint resume, uint data, uint stamp, uint initial, bool paced)
    {
        var a = new Asm(code);
        a.E(0x9C, 0x50, 0x52, 0x64, 0x8B, 0x15); a.D(0x24);
        a.E(0xA1); a.D(data + 28);
        a.E(0x85, 0xC0);
        a.J(0x75, "checkOwner");
        a.E(0xF0, 0x0F, 0xB1, 0x15); a.D(data + 28);
        a.J(0x74, "owner");
        a.L("checkOwner");
        a.E(0x39, 0xD0);
        a.J(0x74, "owner");
        a.E(0xF0, 0xFF, 0x05); a.D(data + 32);
        a.J(0xEB, "restore");
        a.L("owner");
        a.E(0xFF, 0x05); a.D(data);
        a.E(0xFF, 0x05); a.D(data + (paced ? 4u : 24u));
        if (paced)
        {
            // ECX holds the ending clock, ESI the target, and the original
            // globals still hold the last frame stamp and initial elapsed time.
            a.E(0xA1); a.D(initial);
            a.E(0x01, 0x05); a.D(data + 20);
            a.E(0x01, 0x35); a.D(data + 12);
            a.E(0x39, 0xF0);
            a.J(0x73, "publish");
            a.E(0xFF, 0x05); a.D(data + 8);
            a.E(0x8B, 0xD1, 0x2B, 0x15); a.D(stamp);
            a.E(0x29, 0xC2, 0x01, 0x15); a.D(data + 16);
        }
        a.L("publish");
        a.E(0xFF, 0x05); a.D(data);
        a.L("restore");
        a.E(0x5A, 0x58, 0x9D);
        a.E(LimiterStockStore(paced, stamp));
        a.Rel(0xE9, resume);
        return a.Done(0x100);
    }

    static IntPtr InstallSleepAudit(byte[] file)
    {
        if (!SleepAuditStock.SequenceEqual(MapImage(file).Skip((int)(SleepAuditEntry - ImageBase)).Take(SleepAuditStock.Length)) ||
            !SleepAuditStock.SequenceEqual(Read(IntPtr.Zero, SleepAuditEntry, SleepAuditStock.Length)))
            throw new InvalidOperationException("SleepEx audit wrapper signature differs.");
        var data = VirtualAlloc(IntPtr.Zero, (UIntPtr)(SleepAuditHeader + SleepAuditCapacity * SleepAuditRow),
            MEM_COMMIT | MEM_RESERVE, 0x04);
        var code = Alloc(IntPtr.Zero, 4096);
        if (data == IntPtr.Zero || code == IntPtr.Zero)
            throw new InvalidOperationException("Could not allocate SleepEx audit.");
        uint va = unchecked((uint)code.ToInt32());
        Write(IntPtr.Zero, va, BuildSleepAudit(va, SleepAuditEntry + 6, unchecked((uint)data.ToInt32())));
        var jump = new Asm(SleepAuditEntry);
        jump.Rel(0xE9, va);
        jump.E(0x90);
        FlushCode(IntPtr.Zero);
        Write(IntPtr.Zero, SleepAuditEntry, jump.Done(6));
        FlushCode(IntPtr.Zero);
        return data;
    }

    static byte[] BuildSleepAudit(uint code, uint resume, uint data)
    {
        var a = new Asm(code);
        a.E(SleepAuditStock.Take(6).ToArray());
        a.E(0x9C, 0x83, 0x3D); a.D(data); a.E(0);
        a.J(0x74, "stock");
        a.E(0x50, 0x52, 0xB8); a.D(1);
        a.E(0xF0, 0x0F, 0xC1, 0x05); a.D(data + 4);
        // One ticket per 64-call block; vary the sampled offset to avoid a fixed call-site cadence.
        a.E(0x8B, 0xD0, 0xC1, 0xE8, SleepAuditShift, 0x33, 0xD0, 0xF6, 0xC2, (1 << SleepAuditShift) - 1);
        a.J(0x75, "restore");
        a.E(0x3D); a.D(SleepAuditCapacity);
        a.J(0x73, "restore");
        a.E(0x33, 0xD0); // recover the original ticket before scaling the block index
        a.E(0xC1, 0xE0, 4, 0x05); a.D(data + SleepAuditHeader);
        a.E(0x89, 0x10);
        a.E(0x8B, 0x54, 0x24, 12, 0x89, 0x50, 4);
        a.E(0x89, 0x48, 8); // stock already loaded this timeout into ECX
        a.E(0x64, 0x8B, 0x15); a.D(0x24);
        a.E(0x89, 0x50, 12); // publish TID after the record contents
        a.L("restore");
        a.E(0x5A, 0x58);
        a.L("stock");
        a.E(0x9D);
        a.Rel(0xE9, resume);
        return a.Done(0x100);
    }

    static IntPtr InstallPairCullAudit(byte[] file)
    {
        var call = new Asm(PairCullCall);
        call.Rel(0xE8, PairCullEntry);
        var stockCall = call.Done(5);
        var stockDecision = new byte[] { 0x39, 0x72, 0x04, 0x74, 0x0D };
        var image = MapImage(file);
        foreach (var site in new[] { Tuple.Create(PairCullCall, stockCall), Tuple.Create(PairCullDecision, stockDecision) })
        {
            if (!site.Item2.SequenceEqual(image.Skip((int)(site.Item1 - ImageBase)).Take(site.Item2.Length)) ||
                !site.Item2.SequenceEqual(Read(IntPtr.Zero, site.Item1, site.Item2.Length)))
                throw new InvalidOperationException("Pair cleanup audit signature differs at " + site.Item1.ToString("X8"));
        }
        var data = VirtualAlloc(IntPtr.Zero, (UIntPtr)(PairCullEmptyManager + 4), MEM_COMMIT | MEM_RESERVE, 0x04);
        var code = Alloc(IntPtr.Zero, 4096);
        if (data == IntPtr.Zero || code == IntPtr.Zero)
            throw new InvalidOperationException("Could not allocate pair audit.");
        uint va = unchecked((uint)code.ToInt32()), state = unchecked((uint)data.ToInt32());
        Write(IntPtr.Zero, va, BuildPairCullEntryAudit(va, PairCullEntry, state));
        Write(IntPtr.Zero, va + 0x100, BuildPairCullDecisionAudit(va + 0x100, PairCullDecision + 5, 0x99808F, state));
        FlushCode(IntPtr.Zero);
        var jump = new Asm(PairCullDecision);
        jump.Rel(0xE9, va + 0x100);
        var probeCall = new Asm(PairCullCall);
        probeCall.Rel(0xE8, va);
        try
        {
            Write(IntPtr.Zero, PairCullDecision, jump.Done(5));
            Write(IntPtr.Zero, PairCullCall, probeCall.Done(5));
        }
        catch
        {
            Write(IntPtr.Zero, PairCullCall, stockCall);
            Write(IntPtr.Zero, PairCullDecision, stockDecision);
            throw;
        }
        finally { FlushCode(IntPtr.Zero); }
        return data;
    }

    static byte[] BuildPairCullEntryAudit(uint code, uint stock, uint state)
    {
        var a = new Asm(code);
        a.E(0x9C, 0x50, 0x52, 0xF0, 0xFF, 0x05); a.D(state);
        a.E(0x31, 0xC0, 0x83, 0x79, 8, 0);
        a.J(0x75, "record");
        a.E(0x8B, 0xC1, 0xF0, 0xFF, 0x05); a.D(state + 4);
        a.L("record");
        a.E(0xA3); a.D(state + PairCullEmptyManager);
        a.E(0x64, 0x8B, 0x15); a.D(0x24);
        a.E(0x31, 0xC0, 0xF0, 0x0F, 0xB1, 0x15); a.D(state + 16);
        a.J(0x74, "resume");
        a.E(0x3B, 0xC2);
        a.J(0x74, "resume");
        a.E(0xF0, 0xFF, 0x05); a.D(state + 20);
        a.L("resume");
        a.E(0x5A, 0x58, 0x9D);
        a.Rel(0xE9, stock);
        return a.Done(0x100);
    }

    static byte[] BuildPairCullDecisionAudit(uint code, uint resume, uint invalid, uint state)
    {
        var a = new Asm(code);
        a.E(0xF0, 0xFF, 0x05); a.D(state + 8);
        a.E(0x3B, 0x0D); a.D(state + PairCullEmptyManager);
        a.J(0x75, "stock");
        a.E(0xF0, 0xFF, 0x05); a.D(state + 12);
        a.L("stock");
        a.E(0x39, 0x72, 0x04);
        a.J(0x74, "invalid");
        a.Rel(0xE9, resume);
        a.L("invalid");
        a.Rel(0xE9, invalid);
        return a.Done(0x100);
    }

    // Only the scan changes. Its caller owns the buffer, dirty flag, and submission.
    static byte[] BuildParticleScanFast(uint code, uint scanEnd, uint writer, bool unroll)
    {
        var a = new Asm(code);
        a.E(0x8B,0x43,0x0C,0x8B,0x50,0x08,0x8B,0x48,0x0C,0x83,0xC4,0x08,
            0x3B,0xD1,0x89,0x54,0x24,0x10,0x89,0x4C,0x24,0x14);
        a.J(0x74, "exit");
        a.L("group");
        a.E(0x8B,0x02,0x8B,0x70,0x10,0x8B,0x68,0x14,0x3B,0xF5);
        a.J(0x74, "nextGroup");
        a.E(0x8B,0x54,0x24,0x28); // edx = the current bucket

        if (unroll)
        {
            a.L("bulk");
            a.E(0x8D,0x46,0x10,0x3B,0xC5);
            a.J(0x77, "tail");
            for (byte i = 0; i < 4; i++)
            {
                if (i == 0) a.E(0x8B,0x0E);
                else a.E(0x8B,0x4E,(byte)(4*i));
                a.E(0x39,0x51,0x4C);
                a.J(0x74, "hit" + i);
            }
            a.E(0x83,0xC6,0x10);
            a.J(0xEB, "bulk");
            for (byte i = 0; i < 4; i++)
            {
                a.L("hit" + i);
                if (i != 0) a.E(0x83,0xC6,(byte)(4*i));
                a.J(0xEB, "write");
            }
        }
        a.L("tail");
        a.E(0x3B,0xF5);
        a.J(0x74, "groupEnd");
        a.L("entry");
        a.E(0x8B,0x0E,0x39,0x51,0x4C);
        a.J(0x75, "advance");
        a.L("write");
        a.E(0x8B,0x41,0x50,0x0F,0xAF,0x43,0x24,0x8D,0x14,0x80,
            0x8B,0x44,0x24,0x1C,0x8D,0x14,0xD0,0x52,0x51,0x8B,0xCB);
        a.Rel(0xE8, writer);
        a.E(0x8B,0x54,0x24,0x28); // the writer clobbers edx
        if (unroll)
        {
            a.E(0x83,0xC6,0x04);
            a.J(0xEB, "bulk");
        }
        a.L("advance");
        a.E(0x83,0xC6,0x04,0x3B,0xF5);
        a.J(0x75, "entry");
        a.L("groupEnd");
        a.E(0x8B,0x54,0x24,0x10,0x8B,0x4C,0x24,0x14);
        a.L("nextGroup");
        a.E(0x83,0xC2,0x04,0x3B,0xD1,0x89,0x54,0x24,0x10);
        a.J(0x75, "group");
        a.L("exit");
        a.Rel(0xE9, scanEnd);
        return a.Done(512);
    }
}
