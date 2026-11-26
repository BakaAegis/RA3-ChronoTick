using System;
using System.Collections.Generic;
using System.Diagnostics;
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
        public static readonly ReleaseGridProfile Trainer = new ReleaseGridProfile("trainer-compatible 1.12",
            "BBB20686222678209DD16F11FBD8F2025072FE3F2D851EECEFD83639C5AEC0FD",
            0x4D398D, GridQueryEntry, GridQueryLayerGetter, GridMemoPolygonCaller, GridMemoPathGlobal,
            GridMemoPathVtable, 0x6B0930, 0x6B4B70,
            GridMemoWitnessSites.Where(s => s.Address != 0x403601 && s.Address != 0x628D7F).ToArray(),
            new[] { ReleaseSite(0x4035F9, "8B018B106A01FFD2892D303ECE00"),
                    ReleaseSite(0x628D7F, "A3303ECE00") }, GridIntervalCalls);

        public static readonly ReleaseGridProfile Steam = new ReleaseGridProfile("Steam 1.12",
            SteamReplayImageHash + " 1CC9A1D6D5455FD2566B187EAA18E97D66C8E96A83DFEBBB90E122EC05B6F78D"
            + " 29AA6B66FC298188FA42DF7218A1DEA7E181A946A54D0D8841000906F9F4D98E",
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
        return ReleaseProfiles.Trainer.Hashes.Contains(hash) ? ReleaseProfiles.Trainer : null;
    }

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

    static void ReleaseStatus(string dir, string message)
    {
        try { File.AppendAllText(Path.Combine(dir, ReleaseLog), message + "\r\n"); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    static int RunReleaseGrid(string dir, ProcessModule executable)
    {
        string hash = "unavailable", kill = Path.Combine(dir, ReleaseKill);
        IntPtr state = IntPtr.Zero;
        int armOffset = 0;
        try
        {
            byte[] file = File.ReadAllBytes(executable.FileName);
            hash = ReleaseHash(file);
            var p = SelectReleaseProfile(hash);
            if (p == null || IntPtr.Size != 4 || executable.BaseAddress.ToInt64() != ImageBase ||
                !string.Equals(Path.GetFileName(executable.FileName), "RA3_1.12.game", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Unsupported executable.");
            if (File.Exists(kill)) throw new InvalidOperationException("Kill Switch present.");
            var originals = ValidateReleaseProfile(p, MapImage(file), (address, length) => Read(GetCurrentProcess(), address, length));
            uint reader = ProbeWin32("ReadProcessMemory");
            if (reader == 0) throw new InvalidOperationException("Could not resolve the guarded path reader.");
            int repeat = GridRepeatOffset(p.Writers.Length);
            armOffset = 4 + repeat + GridRepeatArmed;
            state = VirtualAlloc(IntPtr.Zero, (UIntPtr)(4 + repeat + GridMemoActiveBytes), MEM_COMMIT | MEM_RESERVE, 4);
            int intervals = p.Calls.GetLength(0) - 1 + p.RootIntervals.Length;
            var slots = VirtualAlloc(IntPtr.Zero, (UIntPtr)(intervals * GridIntervalWords * 4 + 4),
                MEM_COMMIT | MEM_RESERVE, 4);
            var stubs = VirtualAlloc(IntPtr.Zero, (UIntPtr)0x8000, MEM_COMMIT | MEM_RESERVE, 4);
            if (state == IntPtr.Zero || stubs == IntPtr.Zero || slots == IntPtr.Zero)
                throw new InvalidOperationException("Could not allocate release patch memory.");
            uint va = ReleaseVa(stubs), control = ReleaseVa(state), scope = control + 4,
                memo = scope + (uint)repeat, arm = memo + GridRepeatArmed;
            uint path = va + 0x800;
            Action<uint, byte[]> emit = (at, bytes) => Marshal.Copy(bytes, 0, (IntPtr)at, bytes.Length);
            emit(path, BuildMemoPathGate(path, reader, p.PathGlobal, p.PathVtable));
            var patches = new Dictionary<uint, byte[]>();
            Action<uint, uint> redirect = (address, destination) =>
                patches.Add(address, ReleaseRel(address, destination, 0xE9, originals[address].Length));
            emit(va, BuildGridStrideTrial(va, control, p.QuerySite(GridQueryStockWalk), p.QuerySite(GridQueryStockHit),
                p.QuerySite(GridQueryNextCell), p.QuerySite(GridQueryExit), scope: scope, gap: true, repeatOffset: repeat,
                qualifiedMemo: true, activeMemo: true, activeCaller: p.Caller, releaseArm: arm));
            redirect(p.QuerySite(GridQueryLookup), va);

            uint next = va + 0xA00;
            Action<GridWriterSite, uint, byte[]> guarded = (site, target, body) => {
                emit(next, BuildReleaseBypass(next, arm, next + 0x60, site, target));
                emit(next + 0x60, body);
                redirect(site.Address, next);
                next += 0x200;
            };
            uint dispatch = p.Calls[0, 0], dispatchTarget = p.Calls[0, 1];
            guarded(new GridWriterSite(dispatch, 0, 0, originals[dispatch]), dispatchTarget,
                BuildGridRateScope(next + 0x60, scope + GridScopeOwner, dispatchTarget, dispatch + 5, true, memo, path));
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
            Marshal.WriteInt32(state, armOffset, 1);
            new Thread(() => {
                string request = Path.Combine(dir, "RA3Optimization.status-request");
                bool reported = false;
                try
                {
                    while (Marshal.ReadInt32(liveState, liveArm) != 0 && !File.Exists(kill))
                    {
                        bool requested = File.Exists(request);
                        if (requested && !reported)
                            ReleaseStatus(dir, string.Format("Status: pid={0}; armed={1}; scopes={2}; memo_bypasses={3}; canaries={4}; fuse={5}.",
                                Process.GetCurrentProcess().Id, Marshal.ReadInt32(liveState, liveArm),
                                Marshal.ReadInt32(liveState, 4 + repeat + GridMemoQualifiedScopes),
                                Marshal.ReadInt32(liveState, 4 + repeat + GridMemoActiveHits),
                                Marshal.ReadInt32(liveState, 4 + repeat + GridMemoActiveVerified),
                                Marshal.ReadInt32(liveState, 4 + repeat + GridMemoFuseReasons)));
                        reported = requested;
                        Thread.Sleep(100);
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                finally
                {
                    Marshal.WriteInt32(liveState, liveArm, 0);
                    ReleaseStatus(dir, string.Format("Stock fallback; fuse={0}; memo_bypasses={1}.",
                        Marshal.ReadInt32(liveState, 4 + repeat + GridMemoFuseReasons),
                        Marshal.ReadInt32(liveState, 4 + repeat + GridMemoActiveHits)));
                }
            }) { IsBackground = true }.Start();
            ReleaseStatus(dir, "Armed: Multi-gap + Active Positive Memo; " + p.Name + "; SHA-256=" + hash);
        }
        catch (Exception ex)
        {
            if (state != IntPtr.Zero) Marshal.WriteInt32(state, armOffset, 0);
            ReleaseStatus(dir, "Stock fallback; SHA-256=" + hash + "; " + ex.Message);
        }
        return 0;
    }

    static uint ReleaseVa(IntPtr pointer) { return unchecked((uint)pointer.ToInt32()); }
#endif
}
