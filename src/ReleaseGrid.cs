using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;

static partial class Program
{
    sealed class ReleaseGridProfile
    {
        public readonly string Name;
        public readonly string[] Hashes;
        public readonly uint Entry, Query, Getter, Caller, PathGlobal, PathVtable;
        public readonly uint PathConstructor, PathDestructor;
        public readonly GridWriterSite[] Writers, RootIntervals;
        public readonly uint[,] Calls;

        public ReleaseGridProfile(string name, string hashes, uint entry, uint query, uint getter,
            uint caller, uint pathGlobal, uint pathVtable, uint ctor, uint dtor,
            GridWriterSite[] writers, GridWriterSite[] roots, uint[,] calls)
        {
            Name = name; Hashes = hashes.Split(' '); Entry = entry;
            Query = query; Getter = getter; Caller = caller; PathGlobal = pathGlobal; PathVtable = pathVtable;
            PathConstructor = ctor; PathDestructor = dtor;
            Writers = writers; RootIntervals = roots; Calls = calls;
        }

        public uint QuerySite(uint trainerSite) { return Query + (trainerSite - GridQueryEntry); }
    }

    static readonly byte[] ReleaseEntryBytes = ReleaseHex("E8A4030000E935FDFFFF");
    static readonly byte[] ReleaseSelectedCell = ReleaseHex(
        "85C074298B0085C074238B400C85C0741C8B54245C8B4A048D64240039480874088B0085C075F5EB04C6420801");
    static readonly byte[] ReleaseGetter = ReleaseHex("8B8154040000C3");

    static byte[] ReleaseHex(string hex)
    {
        return Enumerable.Range(0, hex.Length / 2).Select(i => Convert.ToByte(hex.Substring(i * 2, 2), 16)).ToArray();
    }

    static GridWriterSite ReleaseSite(uint address, string hex, int store = 0, uint branch = 0)
    {
        return new GridWriterSite(address, store, branch, ReleaseHex(hex));
    }

    // Keep initialized behind a nested type; legacy builds initialize their trial tables separately.
    static class ReleaseProfiles
    {
        public const string EaLaaHash = "419334D833C26AD2C19AA31EE3B5FE21DA7CFE1025BD682898E7582C406EEBC6";

        public static readonly ReleaseGridProfile Trainer = new ReleaseGridProfile("trainer-compatible 1.12",
            "BBB20686222678209DD16F11FBD8F2025072FE3F2D851EECEFD83639C5AEC0FD " + TrainerNoLaaHash,
            0x4D398D, GridQueryEntry, GridQueryLayerGetter, GridMemoPolygonCaller, GridMemoPathGlobal,
            GridMemoPathVtable, 0x6B0930, 0x6B4B70,
            GridMemoWitnessSites.Where(s => s.Address != 0x403601 && s.Address != 0x628D7F).ToArray(),
            new[] { ReleaseSite(0x4035F9, "8B018B106A01FFD2892D303ECE00"),
                    ReleaseSite(0x628D7F, "A3303ECE00") }, GridIntervalCalls);

        public static readonly ReleaseGridProfile Steam = new ReleaseGridProfile("Steam 1.12",
            SteamReplayImageHash + " 1CC9A1D6D5455FD2566B187EAA18E97D66C8E96A83DFEBBB90E122EC05B6F78D"
            + " 29AA6B66FC298188FA42DF7218A1DEA7E181A946A54D0D8841000906F9F4D98E"
#if RA3_V02_TURBO
            + " " + EaLaaHash
#endif
            ,
            0x4D3CCD, 0x6CD3B0, SteamGridGetter, 0x6D1BE6, SteamGridGlobal, 0xC20138, 0x6EF2C0, 0x6F3500,
            new[] {
                ReleaseSite(0x6E6254, "8944970C8B01", 4),
                ReleaseSite(0x6D6C06, "89087468B95490CE00", 2, 0x6D6C72),
                ReleaseSite(0x6D6CFC, "8901B901000000", 2),
                ReleaseSite(0x6C8FB0, "89480C89481089481489481889481C", 15),
                ReleaseSite(0x6D6E21, "A3B08FCE00891F", 7),
                ReleaseSite(0x6D36FE, "A3B08FCE008939", 7),
                ReleaseSite(0x6D3953, "C70600000000", 6),
                ReleaseSite(0x6D3CC0, "C70600000000", 6),
                ReleaseSite(0x6D444D, "A3B08FCE00893E", 7),
                ReleaseSite(0x6D00ED, "C70600000000", 6),
                ReleaseSite(0x6C8F70, "8B4424048B00"),
                ReleaseSite(0x6CD8E0, "8B41305657"),
                ReleaseSite(0x6D0350, "51538A5C240C"),
                ReleaseSite(0x6D3610, "83EC085357"),
                ReleaseSite(0x6EBC10, "5355568B35F08FCE00"),
                ReleaseSite(0x6EC410, "53568BF18B0E"),
                ReleaseSite(0xBC14D0, "A14890CE00")
            },
            new[] { ReleaseSite(0x4035F9, "8B018B106A01FFD2892DC08FCE00"),
                    ReleaseSite(0x667CAF, "A3C08FCE00") },
            new uint[,] {
                { 0xB2A2AE, 0xB29370 },
                { 0x6E8DF6, 0x6E6150 }, { 0x6ECAE0, 0x6E6150 },
                { 0x6DBF8D, 0x6D6CA0 }, { 0x6DBFAD, 0x6D6CA0 },
                { 0x6DF320, 0x6D6CA0 }, { 0x6DF334, 0x6D6CA0 },
                { 0x6F05DB, 0x6D6CA0 }, { 0x6F06F5, 0x6D6CA0 }, { 0x6F0792, 0x6D6CA0 },
                { 0x6D47FA, 0x6D3770 }, { 0x6E3E5F, 0x6D3770 }, { 0x6E3E55, 0x6D41F0 },
                { 0x6D85DA, 0x6D3610 }, { 0x6DDBA8, 0x6D3610 },
                { 0x6D35B8, 0x6D00B0 }, { 0x6D6EF4, 0x6D00B0 }, { 0x6E6350, 0x6D00B0 },
                { 0x6EF2B3, 0x6EC410 }, { 0x6F3576, 0x6EC410 },
                { 0x662BE1, 0x6EC4A0 }, { 0x6F3903, 0x6F3500 }
            });
    }

    static string ReleaseHash(byte[] file)
    {
        using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "");
    }

    static ReleaseGridProfile SelectReleaseProfile(string hash)
    {
        if (ReleaseProfiles.Steam.Hashes.Contains(hash)) return ReleaseProfiles.Steam;
#if RA3_TURBO_LAN || RA3_LAN_AUTO_TRIAL
        if (hash == TurboLanImageHash) return ReleaseProfiles.Trainer;
#endif
        return ReleaseProfiles.Trainer.Hashes.Contains(hash) ? ReleaseProfiles.Trainer : null;
    }

#if RA3_TURBO_LAN || RA3_LAN_AUTO_TRIAL
    const string TurboLanImageHash = "FE4723E235DB63CC7021C3743C793C8569716B000E0465A69B9E12162C9811B3";
#endif

#if RA3_V02_TURBO
    static bool IsTurboBatchImage(string hash)
    {
#if RA3_TURBO_LAN || RA3_LAN_AUTO_TRIAL
        if (hash == TurboLanImageHash) return true;
#endif
        return hash == ReleaseProfiles.Trainer.Hashes[0] ||
            hash == ReleaseProfiles.Steam.Hashes[1] || hash == ReleaseProfiles.Steam.Hashes[2] ||
            hash == ReleaseProfiles.EaLaaHash;
    }
#endif

    static byte[] ReleaseSlice(byte[] image, uint address, int length)
    {
        int offset = checked((int)(address - ImageBase));
        if (length < 1 || offset > image.Length - length)
            throw new InvalidDataException("Release site outside PE image.");
        var bytes = new byte[length];
        Buffer.BlockCopy(image, offset, bytes, 0, length);
        return bytes;
    }

    static byte[] ReleaseRel(uint address, uint target, byte opcode, int length)
    {
        var a = new Asm(address);
        a.Rel(opcode, target);
        while (a.B.Count < length) a.E(0x90);
        return a.Done(length);
    }

    static Dictionary<uint, byte[]> ValidateReleaseProfile(ReleaseGridProfile p, byte[] image,
        Func<uint, int, byte[]> readLive)
    {
        Action<uint, byte[]> verify = (address, expected) => {
            if (!ReleaseSlice(image, address, expected.Length).SequenceEqual(expected) ||
                (readLive != null && !readLive(address, expected.Length).SequenceEqual(expected)))
                throw new InvalidDataException(string.Format("Profile bytes differ at 0x{0:X8}.", address));
        };
        var originals = new Dictionary<uint, byte[]>();
        Action<uint, byte[]> hook = (address, bytes) => {
            if (originals.Any(other => address < other.Key + other.Value.Length &&
                                       other.Key < address + bytes.Length))
                throw new InvalidDataException("Overlapping release hooks.");
            verify(address, bytes);
            originals.Add(address, bytes);
        };
        verify(p.Entry, ReleaseEntryBytes);
        verify(p.Query, ReleaseSlice(image, p.Query, GridQueryLength));
        verify(p.QuerySite(0x68ECE4), ReleaseSelectedCell);
        verify(p.Getter, ReleaseGetter);
        verify(p.Caller - 5, ReleaseRel(p.Caller - 5, p.Query, 0xE8, 5));
        verify(p.Query + 4, BitConverter.GetBytes(p.PathGlobal));
        verify(p.QuerySite(0x68EC42), BitConverter.GetBytes(p.PathGlobal));
        verify(p.PathConstructor + 0x12, new byte[] {0xC7, 0x06}.Concat(BitConverter.GetBytes(p.PathVtable)).ToArray());
        verify(p.PathDestructor + 9, new byte[] {0xC7, 0x06}.Concat(BitConverter.GetBytes(p.PathVtable)).ToArray());
        hook(p.QuerySite(GridQueryLookup), ReleaseHex("8B54245C8B4A04"));
        foreach (var site in p.Writers.Concat(p.RootIntervals)) hook(site.Address, site.Bytes);
        for (int i = 0; i < p.Calls.GetLength(0); ++i)
        {
            uint address = p.Calls[i, 0], target = p.Calls[i, 1];
            hook(address, ReleaseRel(address, target, 0xE8, 5));
            verify(target, ReleaseSlice(image, target, 16));
        }
        return originals;
    }

    static byte[] BuildReleaseBypass(uint code, uint arm, uint enabled, GridWriterSite site, uint target)
    {
        var a = new Asm(code);
        a.E(0x9C, 0x83, 0x3D); a.D(arm); a.E(1);
        a.J(0x75, "stock");
        a.E(0x9D);
        a.Rel(0xE9, enabled);
        a.L("stock");
        a.E(0x9D);
        if (target != 0)
        {
            // The disabled path reinstates the original return address as well as the call target.
            a.E(0x68); a.D(site.Address + 5);
            a.Rel(0xE9, target);
        }
        else
        {
            a.E(site.Bytes.Take(site.StoreLength).ToArray());
            EmitGridWriterTail(a, site);
        }
        return a.Done(0x60);
    }

    static void WriteReleaseTransaction(Dictionary<uint, byte[]> originals, Dictionary<uint, byte[]> replacements,
        Action<uint, byte[]> write, Action flush)
    {
        if (originals.Count != replacements.Count || originals.Any(s =>
            !replacements.ContainsKey(s.Key) || replacements[s.Key].Length != s.Value.Length))
            throw new InvalidDataException("Release hook plan does not match validated sites.");
        var attempted = new List<uint>();
        try
        {
            foreach (var patch in replacements.OrderBy(s => s.Key))
            {
                attempted.Add(patch.Key);
                write(patch.Key, patch.Value);
            }
            flush();
        }
        catch
        {
            foreach (uint address in Enumerable.Reverse(attempted))
                write(address, originals[address]);
            flush();
            throw;
        }
    }

#if RA3_V01_RELEASE
    const string ReleaseKill = "RA3Optimization.kill";
    const string ReleaseLog = "RA3Optimization.log";
    const string ReleaseExactAB = "RA3ExactIndex.ab", ReleaseExactKill = "RA3ExactIndex.kill";

    static void ReleaseStatus(string dir, string message)
    {
        try { File.AppendAllText(Path.Combine(dir, ReleaseLog), message + "\r\n"); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    sealed class ReleaseExactWindow
    {
        const int First = 31661, Last = 31853;
        static readonly int[] CountOffsets = { GridExactBuilds, GridExactHits, GridExactMisses,
            GridExactCanaries, GridExactRejects };
        readonly string dir, marker, kill;
        readonly IntPtr index, process;
        readonly byte[] word = new byte[4];
        readonly long[][] anchors = { new long[Last - First + 1], new long[Last - First + 1] };
        readonly int[] startCounts = new int[CountOffsets.Length];
        uint instance, lastFrame;
        int phase;
        bool measuring;
        public bool Pending { get; private set; }

        public ReleaseExactWindow(string dir, IntPtr index, string marker, string kill)
        {
            this.dir = dir; this.index = index; this.marker = marker; this.kill = kill;
            process = GetCurrentProcess();
            Pending = true;
            ReleaseStatus(dir, "Exact A/B: PID " + Process.GetCurrentProcess().Id +
                "; index OFF; load the benchmark save and hold the benchmark camera.");
        }

        public void Stop(string reason)
        {
            Marshal.WriteInt32(index, GridExactMode, 0);
            if (!Pending) return;
            Pending = false;
            ReleaseStatus(dir, "Exact A/B stopped: " + reason);
        }

        public void CheckFiles()
        {
            if (Pending && (!File.Exists(marker) || File.Exists(kill))) Stop("index kill switch");
        }

        public void Poll()
        {
            int fuse = Marshal.ReadInt32(index, GridExactFuse);
            if (fuse != 0) { Stop("index fuse=" + fuse); return; }
            LogicProbeSample sample;
            if (TryReadLogicProbeSample(process, word, out sample))
                Observe(sample);
        }

        public void Observe(LogicProbeSample sample)
        {
            if (!Pending || sample.Frame == uint.MaxValue) return;
            if (phase == 1)
            {
                if (sample.Frame < First)
                {
                    phase = 2;
                    Marshal.WriteInt32(index, GridExactMode, 1);
                    ReleaseStatus(dir, "Exact A/B: reload detected; index ON; hold the same camera.");
                }
                return;
            }
            if (!measuring)
            {
                if (sample.Frame < First) return;
                if (sample.Frame != First) { Stop("missed first benchmark frame"); return; }
                instance = sample.Instance;
                lastFrame = First;
                measuring = true;
                anchors[phase / 2][0] = sample.Qpc;
                for (int i = 0; i < startCounts.Length; i++)
                    startCounts[i] = Marshal.ReadInt32(index, CountOffsets[i]);
                return;
            }
            if (sample.Instance != instance || sample.Frame < lastFrame || sample.Frame > lastFrame + 1)
            {
                Stop("non-contiguous logic frames within a measured window");
                return;
            }
            if (sample.Frame == lastFrame) return;
            lastFrame = sample.Frame;
            var times = anchors[phase / 2];
            times[sample.Frame - First] = sample.Qpc;
            if (sample.Frame != Last) return;
            measuring = false;
            double tps = Rate(times, 0, Last - First);
            int[] counts = CountOffsets.Select((off, i) =>
                unchecked(Marshal.ReadInt32(index, off) - startCounts[i])).ToArray();
            ReleaseStatus(dir, string.Format(CultureInfo.InvariantCulture,
                "Exact {0}: frames={1}-{2}; tps={3:F6}; builds={4}; hits={5}; first_chain_misses={6}; canaries={7}; rejects={8}.",
                phase == 0 ? "OFF" : "ON", First, Last, tps, counts[0], counts[1], counts[2], counts[3], counts[4]));
            if (phase == 0)
            {
                phase = 1;
                ReleaseStatus(dir, "Exact A/B: OFF complete; reload the same benchmark save in this process.");
                return;
            }
            double offTps = Rate(anchors[0], 0, Last - First);
            var slices = anchors.Select(row => Enumerable.Range(0, 6)
                .Select(i => Rate(row, i * 32, (i + 1) * 32)).ToArray()).ToArray();
            double spread = slices.Max(row => row.Max() - row.Min());
            ReleaseStatus(dir, string.Format(CultureInfo.InvariantCulture,
                "Exact A/B complete: delta={0:+0.000000;-0.000000;0.000000} TPS; within-phase spread={1:F6} TPS; coverage={2}; index OFF.",
                tps - offTps, spread, (counts[1] > 0 || counts[2] > 0) && counts[3] > 0 ? "exercised" : "insufficient"));
            Marshal.WriteInt32(index, GridExactMode, 0);
            Pending = false;
        }

        static double Rate(long[] qpc, int first, int last)
        {
            return (last - first) * (double)Stopwatch.Frequency / (qpc[last] - qpc[first]);
        }
    }

    static int RunReleaseGrid(string dir, ProcessModule executable)
    {
        string hash = "unavailable", kill = Path.Combine(dir, ReleaseKill);
        IntPtr state = IntPtr.Zero;
        int armOffset = 0;
#if RA3_V02_TURBO
        TurboTrial turbo = null;
        CompatProfile profile = null;
        TurboBatchPhase batch = null;
        TurboPairArena pair = null;
#endif
#if RA3_LAN_AUTO
        LanAutoRuntime automatic = null;
#endif
        try
        {
            byte[] file = File.ReadAllBytes(executable.FileName);
            hash = ReleaseHash(file);
            var p = SelectReleaseProfile(hash);
            if (p == null || IntPtr.Size != 4 || executable.BaseAddress.ToInt64() != ImageBase ||
                !string.Equals(Path.GetFileName(executable.FileName), "RA3_1.12.game", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Unsupported executable.");
#if RA3_LAN_AUTO
            bool negotiated = File.Exists(Path.Combine(dir, LanAutoRuntime.Config));
#else
            const bool negotiated = false;
#endif
            string profileName = hash == ReleaseProfiles.EaLaaHash ? "EA 1.12 (Steam code layout)" : p.Name;
            if (File.Exists(kill)) throw new InvalidOperationException("Kill Switch present.");
            var originals = ValidateReleaseProfile(p, MapImage(file), (address, length) => Read(GetCurrentProcess(), address, length));
            string exactMarker = Path.Combine(dir, ReleaseExactAB), exactKill = Path.Combine(dir, ReleaseExactKill);
            bool exactRequested = File.Exists(exactMarker) && !File.Exists(exactKill);
            bool exactTrial = exactRequested && p == ReleaseProfiles.Trainer;
            uint reader = ProbeWin32("ReadProcessMemory");
            if (reader == 0) throw new InvalidOperationException("Could not resolve the guarded path reader.");
            int repeat = GridRepeatOffset(p.Writers.Length);
            armOffset = 4 + repeat + GridRepeatArmed;
            int exactOffset = 4 + repeat + GridMemoActiveBytes;
            state = VirtualAlloc(IntPtr.Zero, (UIntPtr)(exactOffset + (exactTrial ? GridExactBytes : 0)),
                MEM_COMMIT | MEM_RESERVE, 4);
            int intervals = p.Calls.GetLength(0) - 1 + p.RootIntervals.Length;
            var slots = VirtualAlloc(IntPtr.Zero, (UIntPtr)(intervals * GridIntervalWords * 4 + 4),
                MEM_COMMIT | MEM_RESERVE, 4);
            var stubs = VirtualAlloc(IntPtr.Zero, (UIntPtr)0x8000, MEM_COMMIT | MEM_RESERVE, 4);
            if (state == IntPtr.Zero || stubs == IntPtr.Zero || slots == IntPtr.Zero)
                throw new InvalidOperationException("Could not allocate release patch memory.");
            uint va = ReleaseVa(stubs), control = ReleaseVa(state), scope = control + 4,
                memo = scope + (uint)repeat, arm = memo + GridRepeatArmed;
            uint path = va + 0x800, exactCode = va + 0x7800;
            uint exact = exactTrial ? control + (uint)exactOffset : 0;
            uint profileState = 0, profileCode = 0;
            Action<string, uint, uint> profileRange = null;
            Action<uint, byte[]> emit = (at, bytes) => Marshal.Copy(bytes, 0, Ra3Address(at), bytes.Length);
#if RA3_V02_TURBO
            // Freeze the launch plan before the original entry; A/B may select its second
            // round only at the verified teardown/initialization boundary.
            string launchMode = "";
            try { launchMode = File.ReadAllText(Path.Combine(dir, TurboModeFile)).Trim(); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
#if RA3_V03_RELEASE
            // The public build only accepts the documented local Turbo mode.
            if (negotiated || launchMode != "turbo-pair") launchMode = "";
#endif
            uint batchDispatch = p.Calls[0, 1];
            var turboImage = p == ReleaseProfiles.Steam ? TurboImage.Steam : TurboImage.Trainer;
            var batchLifetimes = TurboBatchPhase.Lifetimes.Select(site => new GridWriterSite(
                turboImage.Pair(site.Address), site.StoreLength, site.Branch, site.Bytes)).ToArray();
#if RA3_TURBO_LAN
            bool wantsPairTrial = false;
            bool pairLan = launchMode == "turbo-pair-lan";
            bool freshPair = pairLan;
#else
            bool wantsPairTrial = launchMode == "turbo-pair-ab" && p == ReleaseProfiles.Trainer;
            const bool pairLan = false;
            bool freshPair = launchMode == "turbo-pair";
#endif
            bool wantsBatch = negotiated || launchMode == "turbo-batch" || wantsPairTrial || freshPair;
            if (wantsBatch && !exactTrial && IsTurboBatchImage(hash) &&
                IsProcessorFeaturePresent(PfXmmi64InstructionsAvailable))
            {
                string setting = null, workerFile = Path.Combine(dir, "RA3Turbo.workers");
                try
                {
                    if (File.Exists(workerFile)) setting = File.ReadAllText(workerFile).Trim();
                    int workers;
                    if (!ParseTurboBatchWorkers(setting, out workers) || (wantsPairTrial && workers != 4) ||
                        (pairLan && workers != 4 && workers != 8))
                        throw new InvalidDataException(wantsPairTrial ? "Pair A/B requires exactly 4 Turbo workers." :
                            "Expected 1-8 Turbo workers.");
                    byte[] image = MapImage(file);
                    foreach (var region in new[] {
                        Tuple.Create(turboImage.PolygonCaller, 5),
                        Tuple.Create(turboImage.PolygonSetup, 0x226),
                        Tuple.Create(turboImage.Query, GridQueryLength),
                        Tuple.Create(turboImage.Getter, 7),
                        Tuple.Create(turboImage.Radius, 0x65),
                        Tuple.Create(turboImage.RadiusConstant, 4) })
                        if (!ReleaseSlice(image, region.Item1, region.Item2)
                            .SequenceEqual(Read(GetCurrentProcess(), region.Item1, region.Item2)))
                            throw new InvalidDataException("Turbo batch source bytes differ.");
                    if (CallTarget(image, turboImage.PolygonCaller) != turboImage.PolygonSetup ||
                        p.Calls[0, 1] != turboImage.Pair(TurboBatchPhase.Dispatch))
                        throw new InvalidDataException("Turbo caller routes differ.");
                    foreach (var site in batchLifetimes)
                        if (!site.Bytes.SequenceEqual(ReleaseSlice(image, site.Address, site.Bytes.Length)) ||
                            !site.Bytes.SequenceEqual(Read(GetCurrentProcess(), site.Address, site.Bytes.Length)))
                            throw new InvalidDataException("Turbo batch lifetime bytes differ.");
                    batch = new TurboBatchPhase(image, va + 0x6800, scope, memo, dir, workers,
                        message => ReleaseStatus(dir, message), emit, turboImage);
                }
                catch (Exception ex) { ReleaseStatus(dir, "Turbo Batch preflight: " + ex.Message); }
            }
            if (wantsBatch && batch == null) ReleaseStatus(dir, "Turbo Batch refused preflight; using Compat.");
#if RA3_TURBO_LAN
            if (batch == null) throw new InvalidOperationException("Local Turbo LAN preflight did not arm.");
            bool measure = false;
#else
            bool measure = !negotiated && hash == ReleaseProfiles.Trainer.Hashes[0] &&
                (launchMode == "compat-measure" || launchMode == "turbo-shadow" || batch != null);
#endif
            bool wantsShadow = SelectTurboShadow(launchMode, hash, exactTrial);
            bool wantsPair = SelectTurboAB(launchMode, hash, exactTrial);
            bool qualified = (wantsShadow || wantsPair) && !File.Exists(Path.Combine(dir, "RA3TurboObservation.kill")) &&
                IsProcessorFeaturePresent(PfXmmi64InstructionsAvailable) &&
                ReleaseSlice(MapImage(file), TurboQuerySite, TurboQueryBytes.Length).SequenceEqual(TurboQueryBytes) &&
                Read(GetCurrentProcess(), TurboQuerySite, TurboQueryBytes.Length).SequenceEqual(TurboQueryBytes);
            bool shadow = qualified && wantsShadow, paired = qualified && wantsPair;
            uint shadowCode = va + 0x6800;
            var pairPatches = new Dictionary<uint, byte[]>();
            if ((wantsPairTrial || freshPair || negotiated) && batch != null)
            {
                try
                {
                    if (wantsPairTrial && !originals.ContainsKey(TurboPairArena.InitializeSite))
                        throw new InvalidDataException("Missing Pair world initialization boundary.");
                    byte[] image = MapImage(file);
                    var candidate = new TurboPairArena(image, dir, message => ReleaseStatus(dir, message),
                        freshWorlds: freshPair, layout: turboImage);
                    candidate.AddPatches(image, originals, pairPatches);
                    pair = candidate;
                }
                catch (Exception ex)
                {
#if RA3_TURBO_LAN
                    if (pairLan) throw new InvalidOperationException("Required LAN Pair preflight failed.", ex);
#endif
                    if (freshPair || negotiated) batch = null;
                    ReleaseStatus(dir, "Pair preflight refused: " + ex.Message +
                        (freshPair ? " (using Compat)." : " (Turbo Batch only)."));
                }
            }
            if (paired || shadow || measure)
            {
                try
                {
                    turbo = new TurboTrial(dir, message => ReleaseStatus(dir,
                        batch != null && message.StartsWith("v0.2 Compat measure:", StringComparison.Ordinal)
                            ? message.Replace("Compat measure", "Turbo Batch measure") + batch.Evidence() : message),
                        paired, pair, batch);
                }
                catch (Exception ex) { ReleaseStatus(dir, "Turbo preflight refused: " + ex.GetType().Name); }
            }
            shadow = shadow && turbo != null;
            paired = paired && turbo != null;
            if (launchMode == "turbo-ab" && !paired) ReleaseStatus(dir, "Turbo A/B refused preflight; using Compat.");
            if (SelectCompatProfile(launchMode, hash, exactTrial) &&
                !File.Exists(Path.Combine(dir, CompatProfile.KillFile)) &&
                IsProcessorFeaturePresent(PfXmmi64InstructionsAvailable))
            {
                try { profile = new CompatProfile(dir, scope, memo, message => ReleaseStatus(dir, message)); }
                catch (Exception ex) { ReleaseStatus(dir, "CompatProfile preflight refused: " + ex.GetType().Name); }
                if (profile != null)
                {
                    profileState = profile.Address;
                    profileCode = exactCode;
                    profileRange = profile.Range;
                    for (int i = 0; i < 4; i++)
                    {
                        uint at = profileCode + (uint)(i * GridProfileThunkSize);
                        byte[] thunk = BuildCompatProfileThunk(at, profileState, profile.ThreadId, profile.Callback, i);
                        emit(at, thunk);
                        profile.Range("observer", at, at + (uint)thunk.Length);
                    }
                    profile.Range("release-stubs", va, va + 0x8000);
                }
            }
            if (launchMode == "compat-profile" && profile == null)
                ReleaseStatus(dir, "CompatProfile unavailable; using uninstrumented Compat.");
#endif
            emit(path, BuildMemoPathGate(path, reader, p.PathGlobal, p.PathVtable));
            if (exactTrial) emit(exactCode, BuildGridExactIndex(exactCode, exact, scope, memo, reader));
            var patches = new Dictionary<uint, byte[]>();
            Action<uint, uint> redirect = (address, destination) =>
                patches.Add(address, ReleaseRel(address, destination, 0xE9, originals[address].Length));
            emit(va, BuildGridStrideTrial(va, control, p.QuerySite(GridQueryStockWalk), p.QuerySite(GridQueryStockHit),
                p.QuerySite(GridQueryNextCell), p.QuerySite(GridQueryExit), scope: scope, gap: true, repeatOffset: repeat,
                qualifiedMemo: true, activeMemo: true, activeCaller: p.Caller, releaseArm: arm,
                exact: exact, exactCode: exactCode, profile: profileState, profileCode: profileCode,
                profileRange: profileRange));
            redirect(p.QuerySite(GridQueryLookup), va);
#if RA3_V02_TURBO
            if (batch != null)
            {
                foreach (var patch in pairPatches)
                    if (turbo != null || freshPair || negotiated) patches.Add(patch.Key, patch.Value);
                if (turbo == null && !freshPair && !negotiated) pair = null;
                uint authority = negotiated && pair != null ? pair.AuthorityAddress : 0;
                uint consumer = va + 0x6F00;
                batchDispatch = va + 0x6E00;
                emit(batchDispatch, BuildTurboBatchDispatch(batchDispatch, batch.Address, batch.Callback,
                    turboImage.Pair(TurboBatchPhase.Dispatch), authority));
                emit(consumer, BuildTurboBatchConsumer(consumer, batch.Address, scope, memo,
                    turboImage.PolygonSetup, batch.ThreadId, authority: authority));
                originals.Add(turboImage.PolygonCaller, ReleaseRel(turboImage.PolygonCaller,
                    turboImage.PolygonSetup, 0xE8, 5));
                patches.Add(turboImage.PolygonCaller, ReleaseRel(turboImage.PolygonCaller, consumer, 0xE8, 5));
                uint invalidation = va + 0x7200;
                foreach (var site in batchLifetimes)
                {
                    originals.Add(site.Address, site.Bytes);
                    emit(invalidation, BuildTurboBatchInvalidate(invalidation, batch.Address, site));
                    redirect(site.Address, invalidation);
                    invalidation += 0x40;
                }
            }
            if (shadow || paired)
            {
                originals.Add(TurboQuerySite, TurboQueryBytes);
                emit(shadowCode, paired
                    ? BuildTurboNativeProbe(shadowCode, turbo.Address, turbo.Tid, turbo.Callback, turbo.Native,
                        scope, memo, GridQueryLookup, GridQueryStockHit, GridQueryNextCell)
                    : BuildTurboQueryProbe(shadowCode, turbo.Address, turbo.Tid, turbo.Callback,
                        scope, memo, GridQueryLookup, GridQueryNextCell));
                redirect(TurboQuerySite, shadowCode);
                shadowCode += paired ? 0x400u : 0x180u;
            }
#endif

            uint next = va + 0xA00;
            Action<GridWriterSite, uint, byte[]> guarded = (site, target, body) => {
                uint enabled = next + 0x60;
#if RA3_V02_TURBO
                if ((shadow || paired) && IsTurboWriter(site.Address))
                {
                    uint hook = shadowCode;
                    emit(hook, BuildTurboWriterProbe(hook, turbo.Address, turbo.Tid, turbo.Callback, site.Address, enabled, paired));
                    shadowCode += 0x100;
                    enabled = hook;
                }
                if (pair != null && wantsPairTrial && site.Address == TurboPairArena.InitializeSite)
                    enabled = pair.WorldBridge(enabled);
#endif
                emit(next, BuildReleaseBypass(next, arm, enabled, site, target));
                emit(next + 0x60, body);
                redirect(site.Address, next);
                next += 0x200;
            };
            uint dispatch = p.Calls[0, 0], dispatchTarget = p.Calls[0, 1];
#if RA3_V02_TURBO
            uint activeDispatch = batch != null ? batchDispatch : dispatchTarget;
#else
            uint activeDispatch = dispatchTarget;
#endif
            guarded(new GridWriterSite(dispatch, 0, 0, originals[dispatch]), dispatchTarget,
                BuildGridRateScope(next + 0x60, scope + GridScopeOwner, activeDispatch, dispatch + 5, true, memo, path));
            foreach (var site in p.Writers)
                guarded(site, 0, BuildGridScopeWriterProbe(next + 0x60, scope, 0, site, memo, true));
            uint intervalBase = ReleaseVa(slots);
            for (int i = 0; i < intervals; ++i)
            {
                bool call = i < p.Calls.GetLength(0) - 1;
                uint address = call ? p.Calls[i + 1, 0] : p.RootIntervals[i - p.Calls.GetLength(0) + 1].Address;
                uint target = call ? p.Calls[i + 1, 1] : 0;
                byte[] bytes = originals[address];
                guarded(new GridWriterSite(address, bytes.Length, 0, bytes), target,
                    BuildGridInterval(next + 0x60, address + (uint)bytes.Length, target, call ? null : bytes,
                        memo + GridMemoWriters, intervalBase, intervalBase + 4 + (uint)(i * GridIntervalWords * 4),
                        scope, memo, true));
            }
            if (next > exactCode) throw new InvalidOperationException("Release stubs overlap trial allocation.");
#if RA3_V02_TURBO
            if (next > va + 0x6800 || shadowCode > exactCode)
                throw new InvalidOperationException("Turbo stubs overlap release allocation.");
#endif
#if RA3_LAN_AUTO
            if (negotiated)
                automatic = LanAutoRuntime.AddPatches(dir, hash, MapImage(file), pair, batch, arm, originals, patches);
#endif
            uint old;
            if (!VirtualProtect(stubs, (UIntPtr)0x8000, 0x20, out old))
                throw new InvalidOperationException("Could not make release stubs executable.");
            FlushCode(IntPtr.Zero);
            IntPtr liveState = state;
            int liveArm = armOffset;
            WriteReleaseTransaction(originals, patches, (address, bytes) => Write(IntPtr.Zero, address, bytes),
                () => FlushCode(IntPtr.Zero));
            if (File.Exists(kill)) throw new InvalidOperationException("Kill Switch present.");
            Marshal.WriteInt32(state, 0, GridStrideGapVariant);
            Marshal.WriteInt32(state, 4 + repeat + GridMemoPhase, 1);
            Marshal.WriteInt32(state, 4 + repeat + GridMemoMainTid, unchecked((int)GetCurrentThreadId()));
#if RA3_V02_TURBO
            if (shadow) turbo.Arm();
            if (pair != null && wantsPairTrial)
                ReleaseStatus(dir, "Pair A/B ready: first load is OFF; reload after the OFF fixed window.");
            if (pair != null && freshPair) ReleaseStatus(dir, "Turbo Batch + Pair selected for new worlds.");
            ReleaseStatus(dir, string.Format("v0.2 pid={0}; locked={1}; authoritative=Compat; CPU/profile={2}.",
                Process.GetCurrentProcess().Id, batch != null ? "Turbo Batch (exact positive rows)" :
                    shadow ? "Turbo Shadow" : paired ? "Compat (A/B first world)" : "Compat", profileName));
#endif
            Marshal.WriteInt32(state, armOffset, 1);
#if RA3_LAN_AUTO
            if (automatic != null) automatic.Ready();
#endif
#if RA3_TURBO_LAN
            ReleaseStatus(dir, "Turbo LAN armed: pid=" + Process.GetCurrentProcess().Id + "; " + batch.LiveStatus() +
                (pairLan ? " pair_mode=required." : ""));
#endif
            ReleaseExactWindow window = exactTrial
                ? new ReleaseExactWindow(dir, IntPtr.Add(state, exactOffset), exactMarker, exactKill) : null;
            if (exactRequested && !exactTrial) ReleaseStatus(dir, "Exact A/B unavailable: the fixed benchmark requires the trainer profile.");
#if RA3_V02_TURBO
            Action startBatchEvidence = batch == null ? null : (Action)batch.StartEvidence;
#endif
            new Thread(() => {
                string request = Path.Combine(dir, "RA3Optimization.status-request");
                bool reported = false;
                long statusPoll = 0;
                try
                {
                    while (Marshal.ReadInt32(liveState, liveArm) != 0)
                    {
                        long now = Stopwatch.GetTimestamp();
                        if (now >= statusPoll)
                        {
                            if (File.Exists(kill))
                            {
#if RA3_V02_TURBO
                                if (pair != null && pair.Armed)
                                {
                                    ReleaseStatus(dir, "Pair A/B aborted: global Kill Switch after Pair took authority.");
                                    Environment.FailFast("RA3 Turbo Pair: global Kill Switch.");
                                }
                                if (pair != null) pair.Cancel();
#endif
                                break;
                            }
                            bool requested = File.Exists(request);
                            if (requested && !reported)
                            {
                                ReleaseStatus(dir, string.Format("Status: pid={0}; armed={1}; scopes={2}; memo_bypasses={3}; canaries={4}; fuse={5}.",
                                    Process.GetCurrentProcess().Id, Marshal.ReadInt32(liveState, liveArm),
                                    Marshal.ReadInt32(liveState, 4 + repeat + GridMemoQualifiedScopes),
                                    Marshal.ReadInt32(liveState, 4 + repeat + GridMemoActiveHits),
                                    Marshal.ReadInt32(liveState, 4 + repeat + GridMemoActiveVerified),
                                    Marshal.ReadInt32(liveState, 4 + repeat + GridMemoFuseReasons)));
#if RA3_TURBO_LAN
                                ReleaseStatus(dir, "Turbo LAN status: pid=" + Process.GetCurrentProcess().Id + "; " + batch.LiveStatus() +
                                    (pairLan ? pair.LiveStatus() : ""));
#endif
#if RA3_LAN_AUTO
                                if (automatic != null && batch != null && pair != null)
                                    ReleaseStatus(dir, "LAN auto status: pid=" + Process.GetCurrentProcess().Id + "; " + batch.LiveStatus() + pair.LiveStatus());
#endif
                            }
                            reported = requested;
                            if (window != null) window.CheckFiles();
                            statusPoll = now + Stopwatch.Frequency / 10;
                        }
                        if (window != null && window.Pending) window.Poll();
#if RA3_V02_TURBO
                        if (turbo != null) turbo.Poll(shadow, startBatchEvidence);
                        if (profile != null)
                            profile.Poll(Marshal.ReadInt32(liveState, 4 + repeat + GridRepeatArmed));
                        Thread.Sleep((turbo != null && turbo.Pending) || (profile != null && profile.Pending) ||
                            (window != null && window.Pending) ? 5 : 100);
#else
                        Thread.Sleep(window != null && window.Pending ? 5 : 100);
#endif
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                finally
                {
                    if (window != null) window.Stop("incumbent disarmed");
#if RA3_V02_TURBO
                    if (turbo != null) turbo.Stop("incumbent disarmed", false);
                    if (profile != null) profile.Stop("incumbent disarmed");
#endif
                    Marshal.WriteInt32(liveState, liveArm, 0);
                    ReleaseStatus(dir, string.Format("Stock fallback; fuse={0}; memo_bypasses={1}.",
                        Marshal.ReadInt32(liveState, 4 + repeat + GridMemoFuseReasons),
                        Marshal.ReadInt32(liveState, 4 + repeat + GridMemoActiveHits)));
                }
            }) { IsBackground = true }.Start();
            ReleaseStatus(dir, "Armed: Multi-gap + Active Positive Memo; " + profileName + "; SHA-256=" + hash);
        }
        catch (Exception ex)
        {
#if RA3_V02_TURBO
            if (turbo != null) turbo.Stop("preflight error", false);
            if (profile != null) profile.Stop("preflight error");
#endif
            if (state != IntPtr.Zero) Marshal.WriteInt32(state, armOffset, 0);
            ReleaseStatus(dir, "Stock fallback; SHA-256=" + hash + "; " + ex.Message);
        }
        return 0;
    }

    static uint ReleaseVa(IntPtr pointer) { return unchecked((uint)pointer.ToInt32()); }
#endif
}
