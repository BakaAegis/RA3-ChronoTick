using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;

static partial class Program
{
    const uint GridQueryEntry = 0x68E960, GridQueryLookup = 0x68ECF5;
    const uint GridQueryNextCell = 0x68ED11, GridQueryExit = 0x68EE3F;
    const uint GridQueryStockWalk = 0x68ED00, GridQueryStockHit = 0x68ED0D;
    const uint GridQueryLayerGetter = 0x6DD8B0;
    const int GridQueryLength = 0x4EF;
    const string SteamReplayImageHash = "DC54C54AA40D48BF2605CD5616F01E19FB1B3859B9DBE03DFA6DC28E6921E4B0";
    const uint SteamGridDelta = 0x6CD3B0 - GridQueryEntry;
    const uint SteamGridGlobal = 0xCE8FC0, SteamGridGetter = 0x71BDF0;
    const uint SteamReplaySession = 0xCE8160, SteamReplayEof = 0x6426F0, SteamReplayChunk = 0x664C60;
    const uint LocalReplaySession = 0xCE2FD0, LocalReplayEof = 0x6038B0, LocalReplayChunk = 0x625D30;
    const uint SteamReplayGapOffset = 0x100;
    const int SteamReplayTidOffset = 4, SteamReplayAdmissionsOffset = 8;
    const uint GridQueryGetterCall = 0x68EC4F;
    const int GridCallCapacity = 512, GridCallHeader = 64, GridCallRecord = 64;
    const int GridHeadLimit = 128, GridHeadFields = 20, GridHeadRecord = 4 * (GridHeadFields + GridHeadLimit);
    const int GridAuditFields = 31, GridAuditRecord = 4 * (GridAuditFields + GridHeadLimit);
    const int GridAuditWrites = GridCallHeader + GridCallCapacity * GridAuditRecord;
    const int GridAuditThreadSlots = 32, GridAuditSiteBytes = 8 + 8 * GridAuditThreadSlots;
    const uint GridCompareCall = 0x796CA8, GridCompareTarget = 0x6EF7A0;
    const uint GridPairDispatchCall = 0x99901E, GridPairDispatchTarget = 0x9980E0;
    const int GridStridePrefetchVariant = 4, GridStridePrefetchDistance = 16;
    const int GridStrideGapVariant = 5, GridStrideGapSteps = 4, GridStrideMaxGap = 3;
    // Offsets from the rate counter block, not the preceding stride selector.
    const int GridScopeOwner = 8, GridScopeWrites = 24, GridScopeDirty = 28, GridScopeDirtyQueries = 32;
    const int GridScopeStartWrites = 36, GridScopeStartQueries = 40, GridScopeWriterStats = 44;
    const int GridScopeWriterSize = 12;
    const int GridRepeatSlots = 4096, GridRepeatHeader = 48, GridRepeatEntrySize = 16, GridRepeatCounters = 8;
    const int GridRepeatVisits = 20, GridRepeatAgreedVisits = 24, GridRepeatPositiveVisits = 28;
    const int GridRepeatLastGeneration = 32, GridRepeatArmed = 36;
    const int GridMemoRejected = 40, GridMemoWriters = 44;
    const int GridRepeatSampleMask = 63;
    const int GridMemoShadowSlots = 256, GridMemoShadowSampleMask = 15;
    const int GridMemoScopeBlocked = GridRepeatHeader + GridMemoShadowSlots * GridRepeatEntrySize;
    const int GridMemoMainTid = GridMemoScopeBlocked + 4, GridMemoPhase = GridMemoMainTid + 4;
    const int GridMemoFuseReasons = GridMemoPhase + 4, GridMemoQualifiedScopes = GridMemoFuseReasons + 4;
    const int GridMemoStateBytes = GridMemoQualifiedScopes + 4;
    const int GridMemoActiveHits = GridMemoStateBytes, GridMemoActiveVerified = GridMemoActiveHits + 4;
    const int GridMemoActiveBytes = GridMemoActiveVerified + 4, GridMemoActiveCanaryMask = 63;
    const int GridExactMode = 0, GridExactFuse = 4, GridExactScope = 8, GridExactToken = 12,
        GridExactHead = 16, GridExactStage = 20, GridExactStamp = 24, GridExactBuilds = 28,
        GridExactHits = 32, GridExactMisses = 36, GridExactCanaries = 40, GridExactRejects = 44,
        GridExactSamples = 48, GridExactTable = 64, GridExactCapacity = 2048,
        GridExactBytes = GridExactTable + GridExactCapacity * 8, GridExactCanaryMask = 63;
    const byte GridMemoForeign = 1, GridMemoPathUnknown = 2, GridMemoCanaryMismatch = 4;
    const uint GridMemoPathGlobal = 0xCE3E30, GridMemoPathVtable = 0xC18E20;
    const uint GridMemoPolygonCaller = 0x693216;
    static int GridRepeatOffset(int writers) { return (GridScopeWriterStats + GridScopeWriterSize * writers + 15) & ~15; }

    static bool IsSteamReplayImage(byte[] file)
    {
        using (var sha = System.Security.Cryptography.SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "") == SteamReplayImageHash;
    }

    static byte[] BuildSteamReplayLookupJump(uint site, uint destination)
    {
        var a = new Asm(site);
        a.Rel(0xE9, destination);
        a.E(0x90, 0x90);
        return a.Done(7);
    }

    static byte[] BuildSteamReplayMultiGap(uint code, uint control, uint sessionGlobal, uint stockWalk,
        uint nextCell, uint exit)
    {
        var a = new Asm(code);
        a.E(0x83, 0x3D); a.D(control); a.E(1);
        a.J(0x75, "stock");
        a.E(0x64, 0x8B, 0x15); a.D(0x24);
        a.E(0x3B, 0x15); a.D(control + SteamReplayTidOffset);
        a.J(0x75, "stock");
        EmitLocalReplayGuard(a, sessionGlobal, SteamReplayEof, SteamReplayChunk, "stock");
        a.E(0x83, 0x3D); a.D(control); a.E(1);
        a.J(0x75, "stock");
        a.E(0xFF, 0x05); a.D(control + SteamReplayAdmissionsOffset);
        a.E(0x8B, 0x54, 0x24, 0x5C, 0x8B, 0x4A, 4);
        a.Rel(0xE9, code + SteamReplayGapOffset);
        a.L("stock");
        a.E(0x8B, 0x54, 0x24, 0x5C, 0x8B, 0x4A, 4);
        a.Rel(0xE9, stockWalk);

        var stub = new byte[SteamReplayGapOffset + 0x100];
        a.Done((int)SteamReplayGapOffset).CopyTo(stub, 0);
        BuildGridStrideWalk(code + SteamReplayGapOffset, nextCell, exit, early: true, gap: true)
            .CopyTo(stub, SteamReplayGapOffset);
        return stub;
    }

    static void EmitLocalReplayGuard(Asm a, uint sessionGlobal, uint eof, uint chunk, string fallback)
    {
        a.E(0x8B, 0x15); a.D(sessionGlobal);
        a.E(0x85, 0xD2);
        a.J(0x74, fallback);
        a.E(0x83, 0x7A, 0x24, 1);
        a.J(0x75, fallback);
        a.E(0x83, 0xBA); a.D(0x2078); a.E(3);
        a.J(0x75, fallback);
        a.E(0x8B, 0x92); a.D(0x1BD8);
        a.E(0x85, 0xD2);
        a.J(0x74, fallback);
        // The local replay loader installs these two callbacks on its file stream.
        a.E(0x81, 0x7A, 0x7C); a.D(eof);
        a.J(0x75, fallback);
        a.E(0x81, 0xBA); a.D(0x80); a.D(chunk);
        a.J(0x75, fallback);
    }

#if STEAM_REPLAY_TRIAL
    static int RunSteamReplayMultiGap(string dir, ProcessModule executable)
    {
        string arm = Path.Combine(dir, "RA3ReplayMultiGap.arm");
        string kill = Path.Combine(dir, "RA3ReplayMultiGap.kill");
        string log = Path.Combine(dir, "RA3ReplayMultiGap.log");
        if (!File.Exists(arm) || File.Exists(kill)) return 0;
        try
        {
            if (IntPtr.Size != 4 || executable.BaseAddress.ToInt64() != ImageBase ||
                !string.Equals(Path.GetFileName(executable.FileName), "RA3_1.12.game", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Unexpected Steam replay executable or image base.");
            var file = File.ReadAllBytes(executable.FileName);
            if (!IsSteamReplayImage(file))
                throw new InvalidOperationException("Steam replay trial requires the exact depot executable.");
            var image = MapImage(file);
            var sites = new[] { Tuple.Create(GridQueryEntry + SteamGridDelta, GridQueryLength),
                Tuple.Create(SteamGridGetter, 7), Tuple.Create(0x664CB0u, 0x110),
                Tuple.Create(SteamReplayEof, 0x10), Tuple.Create(SteamReplayChunk, 0x43),
                Tuple.Create(0x65F5A0u, 0x3B) };
            foreach (var site in sites)
                if (!image.Skip((int)(site.Item1 - ImageBase)).Take(site.Item2)
                          .SequenceEqual(Read(IntPtr.Zero, site.Item1, site.Item2)))
                    throw new InvalidOperationException("Steam replay trial site differs in memory.");

            var state = VirtualAlloc(IntPtr.Zero, (UIntPtr)16, MEM_COMMIT | MEM_RESERVE, 4);
            var code = Alloc(IntPtr.Zero, 4096);
            if (code == IntPtr.Zero || state == IntPtr.Zero)
                throw new InvalidOperationException("Could not allocate the Steam replay trial.");
            uint va = unchecked((uint)code.ToInt32()), control = unchecked((uint)state.ToInt32());
            int tid = unchecked((int)GetCurrentThreadId());
            Marshal.WriteInt32(state, SteamReplayTidOffset, tid);
            Write(IntPtr.Zero, va, BuildSteamReplayMultiGap(va, control, SteamReplaySession,
                GridQueryStockWalk + SteamGridDelta, GridQueryNextCell + SteamGridDelta, GridQueryExit + SteamGridDelta));
            File.WriteAllText(log, string.Format("pid={0} tid={1} control=0x{2:X8} code=0x{3:X8}\r\n",
                Process.GetCurrentProcess().Id, tid, control, va));

            var monitor = new Thread(() => {
                try
                {
                    while (File.Exists(arm) && !File.Exists(kill))
                        Thread.Sleep(100);
                }
                catch (Exception) { }
                finally
                {
                    Marshal.WriteInt32(state, 0);
                }
            }) { IsBackground = true };
            FlushCode(IntPtr.Zero);
            uint lookup = GridQueryLookup + SteamGridDelta;
            Write(IntPtr.Zero, lookup, BuildSteamReplayLookupJump(lookup, va));
            FlushCode(IntPtr.Zero);
            Marshal.WriteInt32(state, 1);
            try { monitor.Start(); }
            catch
            {
                Marshal.WriteInt32(state, 0);
                throw;
            }
        }
        catch (Exception ex)
        {
            try { File.AppendAllText(log, "Disabled: " + ex.Message + "\r\n"); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        return 0;
    }
#endif

    static uint InstallGridHeadProbe(byte[] file, IntPtr data, GridWriterSite[] writers,
        bool shadow = false, bool continuousWriters = false)
    {
        bool audit = writers.Length != 0;
        var image = MapImage(file);
        var sites = new[] { Tuple.Create(GridQueryEntry, GridQueryLength), Tuple.Create(0x6DD8B0u, 7),
                            Tuple.Create(0x693000u, 0x220), Tuple.Create(0x694AA0u, 0x12A),
                            Tuple.Create(GridCompareTarget, 0xF5), Tuple.Create(GridCompareCall, 5) };
        foreach (var site in sites)
            if (!image.Skip((int)(site.Item1 - ImageBase)).Take(site.Item2)
                      .SequenceEqual(Read(IntPtr.Zero, site.Item1, site.Item2)))
                throw new InvalidOperationException("Live grid probe site differs from the verified build.");
        if (CallTarget(image, GridCompareCall) != GridCompareTarget)
            throw new InvalidOperationException("Unexpected comparison target.");
        foreach (var writer in writers)
            if (!image.Skip((int)(writer.Address - ImageBase)).Take(writer.Bytes.Length).SequenceEqual(writer.Bytes) ||
                !Read(IntPtr.Zero, writer.Address, writer.Bytes.Length).SequenceEqual(writer.Bytes))
                throw new InvalidOperationException("Live grid writer differs from the verified build.");

        const uint writerOffset = 0x1000, writerStride = 0x100;
        var code = Alloc(IntPtr.Zero, checked((int)(writerOffset + writerStride * (uint)writers.Length)));
        if (code == IntPtr.Zero) throw new InvalidOperationException("Could not allocate grid head probe code.");
        uint va = unchecked((uint)code.ToInt32()), state = unchecked((uint)data.ToInt32());
        var body = image.Skip((int)(GridQueryEntry - ImageBase)).Take(GridQueryLength).ToArray();
        var normal = new Asm(va + 0x300);
        normal.E(body.Take(8).ToArray());
        normal.Rel(0xE9, GridQueryEntry + 8);
        Write(IntPtr.Zero, va + 0x300, normal.Done(0x100));
        uint compareReturn;
        uint walker = shadow ? va + 0xE00 : 0;
        if (shadow) Write(IntPtr.Zero, walker, BuildFirstListWalker(walker));
        Write(IntPtr.Zero, va + 0x200, BuildGridCompareProbe(va + 0x200, GridCompareTarget, state, out compareReturn, shadow));
        Write(IntPtr.Zero, va, BuildGridHeadEntry(va, va + 0x300, va + 0x400, state, compareReturn, audit: audit, shadow: shadow));
        Write(IntPtr.Zero, va + 0x400, BuildGridHeadQuery(body, va + 0x400, 0xCE3E30, 0x6DD8B0, audit, walker));
        for (int i = 0; i < writers.Length; i++)
        {
            uint entry = va + writerOffset + (uint)i * writerStride;
            Write(IntPtr.Zero, entry, BuildGridWriterProbe(entry, state, i, writers[i], continuousWriters));
        }
        var queryJump = new Asm(GridQueryEntry);
        queryJump.Rel(0xE9, va);
        queryJump.E(0x90, 0x90, 0x90);
        var compareCall = new Asm(GridCompareCall);
        compareCall.Rel(0xE8, va + 0x200);
        FlushCode(IntPtr.Zero);
        Write(IntPtr.Zero, GridQueryEntry, queryJump.Done(8));
        Write(IntPtr.Zero, GridCompareCall, compareCall.Done(5));
        for (int i = 0; i < writers.Length; i++)
            Write(IntPtr.Zero, writers[i].Address, BuildGridWriterJump(writers[i], va + writerOffset + (uint)i * writerStride));
        FlushCode(IntPtr.Zero);
        return va;
    }

    static byte[] BuildGridCompareProbe(uint code, uint target, uint state, out uint compareReturn, bool shadow = false)
    {
        var a = new Asm(code);
        a.E(0x9C, 0x83, 0x3D); a.D(state); a.E(0);
        a.J(0x74, "normal");
        a.E(0x81, 0x3D); a.D(state + 4); a.D(GridCallCapacity);
        a.J(0x73, "normal");
        // Private slots follow the original thiscall argument. This+8 is the second target.
        if (shadow) a.E(0x50, 0x8B, 0x41, 8, 0x87, 0x04, 0x24);
        a.E(0x50, 0xB8); a.D(1);
        a.E(0xF0, 0x0F, 0xC1, 0x05); a.D(state + 12);
        a.E(0x87, 0x04, 0x24, 0xFF, 0x74, 0x24, (byte)(shadow ? 16 : 12),
            0xFF, 0x74, 0x24, (byte)(shadow ? 12 : 8), 0x9D);
        a.Rel(0xE8, target);
        compareReturn = code + (uint)a.B.Count;
        a.E(0x8D, 0x64, 0x24, (byte)(shadow ? 12 : 8), 0xC2, 4, 0);
        a.L("normal");
        a.E(0x9D);
        a.Rel(0xE9, target);
        return a.Done(0x100);
    }

    static byte[] BuildGridHeadEntry(uint code, uint normal, uint query, uint state, uint compareReturn,
        uint queryReturn = 0x693216, bool audit = false, bool shadow = false)
    {
        var a = new Asm(code);
        a.E(0x9C, 0x83, 0x3D); a.D(state); a.E(0);
        a.J(0x74, "unarmed");
        a.E(0x60, 0x8D, 0x6C, 0x24, 36);
        a.E(0x81, 0x7D, 0); a.D(queryReturn);
        a.J(0x75, "restore");
        a.E(0x81, 0x7D, 0x50); a.D(0x694BB1);
        a.J(0x75, "restore");
        a.E(0x83, 0x7D, 12, 4);
        a.J(0x75, "restore");
        a.E(0x81, 0xBD); a.D(0x94); a.D(0x6EF7E4);
        a.J(0x74, "member");
        a.E(0x81, 0xBD); a.D(0x94); a.D(0x6EF7FA);
        a.J(0x75, "restore");
        a.L("member");
        a.E(0x81, 0xBD); a.D(0xA8); a.D(compareReturn);
        a.J(0x75, "restore");
        a.E(0x81, 0x3D); a.D(state + 4); a.D(GridCallCapacity);
        a.J(0x73, "restore");
        a.E(0xF0, 0xFF, 0x05); a.D(state + 8);
        a.E(0x83, 0x3D); a.D(state); a.E(0);
        a.J(0x74, "release");
        a.E(0xB8); a.D(1);
        a.E(0xF0, 0x0F, 0xC1, 0x05); a.D(state + 4);
        a.E(0x3D); a.D(GridCallCapacity);
        a.J(0x73, "release");
        a.E(0x69, 0xF0); a.D((uint)(audit ? GridAuditRecord : GridHeadRecord));
        a.E(0x81, 0xC6); a.D(state + GridCallHeader);
        a.E(0x8B, 0x95); a.D(0x94); a.E(0x89, 0x16);
        a.E(0xC7, 0x46, 4); a.D(GridCompareCall + 5);
        a.E(0x8B, 0x95); a.D(0xB0); a.E(0x89, 0x56, 52);
        a.E(0x8B, 0x4D, 20, 0x8B, 0x11, 0x89, 0x56, 8, 0x8B, 0x51, 4, 0x89, 0x56, 12,
            0x8B, 0x55, 16, 0x89, 0x56, 16, 0x0F, 0xB6, 0x51, 8, 0x89, 0x56, 68);
        for (byte axis = 0; axis < 2; axis++)
        {
            a.E(0x8B, 0x4D, (byte)(4 + 4 * axis));
            for (byte i = 0; i < 4; i++)
                a.E(0x8B, 0x51, (byte)(4 * i), 0x89, 0x56, (byte)(20 + 16 * axis + 4 * i));
        }
        a.E(0x33, 0xC0);
        foreach (byte offset in new byte[] {56, 60, 64, 76}) a.E(0x89, 0x46, offset);
        if (audit)
        {
            foreach (byte offset in new byte[] {84, 88, 92, 96, 116}) a.E(0x89, 0x46, offset);
            a.E(0xC7, 0x46, 120, 0xFF, 0xFF, 0xFF, 0xFF);
            if (shadow) { a.E(0x8B, 0x85); a.D(0xB4); a.E(0x89, 0x46, 116); }
            a.E(0x64, 0xA1); a.D(0x24); a.E(0x89, 0x46, 80); // Win32 thread ID
            a.E(0xA1); a.D(state + 16); a.E(0x89, 0x46, 108);
            a.E(0xA1); a.D(state + 20); a.E(0x89, 0x46, 100);
        }
        // The capture-only clone sees the original arguments plus this record pointer.
        a.E(0x56);
        for (byte offset = 20; offset >= 4; offset -= 4) a.E(0xFF, 0x75, offset);
        a.E(0x8B, 0x45, 0xF8, 0x8B, 0x4D, 0xF4, 0x8B, 0x55, 0xF0, 0xFF, 0x75, 0xFC, 0x9D);
        a.Rel(0xE8, query);
        a.E(0x9C, 0x8F, 0x45, 0xFC, 0x8D, 0x64, 0x24, 24);
        a.E(0x89, 0x45, 0xF8, 0x89, 0x4D, 0xF4, 0x89, 0x55, 0xF0);
        a.E(0x8B, 0x4D, 20, 0x0F, 0xB6, 0x51, 8, 0x89, 0x56, 72);
        if (audit)
        {
            a.E(0xA1); a.D(state + 20); a.E(0x89, 0x46, 104);
            a.E(0xA1); a.D(state + 16); a.E(0x89, 0x46, 112);
        }
        a.E(0xF0, 0xFF, 0x0D); a.D(state + 8);
        a.E(0x61, 0x9D, 0xC3);
        a.L("release");
        a.E(0xF0, 0xFF, 0x0D); a.D(state + 8);
        a.L("restore");
        a.E(0x61);
        a.L("unarmed");
        a.E(0x9D);
        a.Rel(0xE9, normal);
        return a.Done(0x200);
    }

    static byte[] BuildGridHeadQuery(byte[] original, uint code, uint global, uint getter,
        bool audit = false, uint walker = 0)
    {
        const uint lookup = 0x500, layer = 0x580, walk = 0x600;
        var body = new byte[audit ? 0x700 : 0x600];
        original.CopyTo(body, 0);
        foreach (uint site in new[] {0x68E964u, 0x68EC42u})
            BitConverter.GetBytes(global).CopyTo(body, (int)(site - GridQueryEntry));
        uint previousLookup = GridQueryLookup - GridQueryEntry;
        var redirect = new Asm(code + previousLookup);
        redirect.Rel(0xE9, code + lookup);
        redirect.E(0x90, 0x90);
        redirect.Done(7).CopyTo(body, previousLookup);
        redirect = new Asm(code + GridQueryGetterCall - GridQueryEntry);
        redirect.Rel(0xE8, code + layer);
        redirect.Done(5).CopyTo(body, GridQueryGetterCall - GridQueryEntry);

        var a = new Asm(code + lookup);
        a.E(0x9C, 0x51, 0x52, 0x8B, 0x4C, 0x24, 0x6C, 0x8B, 0x51, 76, 0xFF, 0x41, 76);
        a.E(0x81, 0xFA); a.D(GridHeadLimit);
        a.J(0x73, "full");
        a.E(0x89, 0x44, 0x91, (byte)(4 * (audit ? GridAuditFields : GridHeadFields)));
        a.L("full");
        if (walker != 0)
        {
            a.E(0x81, 0x39); a.D(0x6EF7E4);
            a.J(0x75, "original");
            a.E(0x83, 0x79, 76, 1);
            a.J(0x75, "original");
            a.E(0x50, 0x51, 0xFF, 0x71, 116, 0xFF, 0x71, 12, 0x50);
            a.Rel(0xE8, walker);
            a.E(0x83, 0xC4, 12, 0x59, 0x89, 0x41, 120, 0x58);
            a.L("original");
        }
        a.E(0x5A, 0x59, 0x9D);
        a.E(original.Skip((int)previousLookup).Take(7).ToArray());
        a.Rel(0xE9, code + (audit ? walk : previousLookup + 7));
        a.Done((int)(layer - lookup)).CopyTo(body, lookup);

        a = new Asm(code + layer);
        a.Rel(0xE8, getter);
        a.E(0x9C, 0x52, 0x8B, 0x54, 0x24, 0x6C, 0x83, 0x7A, 60, 0);
        a.J(0x74, "first");
        a.E(0x39, 0x42, 56);
        a.J(0x74, "count");
        a.E(0xC7, 0x42, 64, 1, 0, 0, 0);
        a.J(0xEB, "count");
        a.L("first");
        a.E(0x89, 0x42, 56);
        a.L("count");
        a.E(0xFF, 0x42, 60, 0x5A, 0x9D, 0xC3);
        a.Done((int)(walk - layer)).CopyTo(body, layer);
        if (audit)
        {
            a = new Asm(code + walk);
            // Same stock ordering: stop this list on its first hit and keep scanning later cells.
            a.E(0x56, 0x57, 0x8B, 0x74, 0x24, 0x68, 0x33, 0xFF);
            a.L("node");
            a.E(0x47, 0x39, 0x48, 8);
            a.J(0x74, "hit");
            a.E(0x8B, 0x00, 0x85, 0xC0);
            a.J(0x75, "node");
            a.J(0xEB, "done");
            a.L("hit");
            a.E(0xC6, 0x42, 8, 1, 0x83, 0x7E, 96, 0);
            a.J(0x75, "done");
            a.E(0x8B, 0x46, 76, 0x89, 0x46, 88, 0x89, 0x7E, 92,
                0x8B, 0x46, 84, 0x03, 0xC7, 0x89, 0x46, 96);
            a.L("done");
            a.E(0x01, 0x7E, 84, 0x5F, 0x5E);
            a.Rel(0xE9, code + GridQueryNextCell - GridQueryEntry);
            a.Done(body.Length - (int)walk).CopyTo(body, walk);
        }
        return body;
    }

    static byte[] BuildFirstListWalker(uint code)
    {
        var a = new Asm(code);
        a.E(0x53,0x56,0x57,0x8B,0x44,0x24,16,0x8B,0x4C,0x24,20,0x8B,0x54,0x24,24,0x33,0xDB);
        a.E(0xBF); a.D(4096);
        a.E(0x85,0xC0);
        a.J(0x74, "done");
        a.L("both");
        a.E(0x4F);
        a.J(0x78, "unknown");
        a.E(0x8B,0x70,8,0x3B,0xF1);
        a.J(0x74, "first");
        a.E(0x3B,0xF2);
        a.J(0x74, "second");
        a.E(0x8B,0x00,0x85,0xC0);
        a.J(0x75, "both");
        a.J(0xEB, "done");
        a.L("first");
        a.E(0xBB); a.D(1);
        a.E(0x3B,0xCA);
        a.J(0x74, "found");
        a.E(0x8B,0xCA);
        a.J(0xEB, "next");
        a.L("second");
        a.E(0xBB); a.D(2);
        a.L("next");
        a.E(0x8B,0x00,0x85,0xC0);
        a.J(0x74, "done");
        a.E(0x4F);
        a.J(0x78, "unknown");
        a.E(0x39,0x48,8);
        a.J(0x75, "next");
        a.L("found");
        a.E(0xBB); a.D(3);
        a.J(0xEB, "done");
        a.L("unknown");
        a.E(0xBB); a.D(uint.MaxValue);
        a.L("done");
        a.E(0x8B,0xC3,0x5F,0x5E,0x5B,0xC3);
        return a.Done(0x100);
    }

    sealed class GridWriterSite
    {
        public readonly uint Address, Branch;
        public readonly int StoreLength;
        public readonly byte[] Bytes;
        public GridWriterSite(uint address, int storeLength, uint branch, params byte[] bytes)
        { Address = address; StoreLength = storeLength; Branch = branch; Bytes = bytes; }
    }

    static readonly GridWriterSite[] GridWriterSites = {
        new GridWriterSite(0x6A78C4, 4, 0, 0x89,0x44,0x97,0x0C, 0x8B,0x01),
        new GridWriterSite(0x698226, 2, 0x698292, 0x89,0x08, 0x74,0x68, 0xB9,0xC4,0x3E,0xCE,0),
        new GridWriterSite(0x69831C, 2, 0, 0x89,0x01, 0xB9,1,0,0,0)
    };

    // Include the preceding free-list store where branches target the instruction after a detach.
    static readonly GridWriterSite[] GridLifetimeSites = GridWriterSites.Concat(new[] {
        new GridWriterSite(0x68A580, 15, 0,
            0x89,0x48,0x0C, 0x89,0x48,0x10, 0x89,0x48,0x14, 0x89,0x48,0x18, 0x89,0x48,0x1C),
        new GridWriterSite(0x698441, 7, 0, 0xA3,0x20,0x3E,0xCE,0x00, 0x89,0x1F),
        new GridWriterSite(0x694D6E, 7, 0, 0xA3,0x20,0x3E,0xCE,0x00, 0x89,0x39),
        new GridWriterSite(0x694FC3, 6, 0, 0xC7,0x06,0,0,0,0),
        new GridWriterSite(0x695330, 6, 0, 0xC7,0x06,0,0,0,0),
        new GridWriterSite(0x695ABD, 7, 0, 0xA3,0x20,0x3E,0xCE,0x00, 0x89,0x3E),
        new GridWriterSite(0x69171D, 6, 0, 0xC7,0x06,0,0,0,0)
    }).ToArray();

    static GridWriterSite GridScopeEntrySite(uint address, params byte[] prefix)
    {
        return new GridWriterSite(address, 0, 0, prefix);
    }

    static readonly GridWriterSite[] GridMemoWitnessSites = GridLifetimeSites.Concat(new[] {
        GridScopeEntrySite(0x68A540, 0x8B,0x44,0x24,0x04, 0x8B,0x00),
        GridScopeEntrySite(0x68EF10, 0x8B,0x41,0x30, 0x56,0x57),
        GridScopeEntrySite(0x691980, 0x51,0x53, 0x8A,0x5C,0x24,0x0C),
        GridScopeEntrySite(0x694C80, 0x83,0xEC,0x08, 0x53,0x57),
        GridScopeEntrySite(0x6AD280, 0x53,0x55,0x56, 0x8B,0x35,0x60,0x3E,0xCE,0x00),
        GridScopeEntrySite(0x6ADA80, 0x53,0x56, 0x8B,0xF1, 0x8B,0x0E),
        GridScopeEntrySite(0xBC0800, 0xA1,0xB8,0x3E,0xCE,0x00),
        GridScopeEntrySite(0x403601, 0x89,0x2D,0x30,0x3E,0xCE,0x00),
        GridScopeEntrySite(0x628D7F, 0xA3,0x30,0x3E,0xCE,0x00)
    }).ToArray();

    static int GridAuditBytes(int writers) { return GridAuditWrites + writers * GridAuditSiteBytes; }

    static byte[] BuildGridWriterJump(GridWriterSite site, uint target)
    {
        var jump = new Asm(site.Address);
        jump.Rel(0xE9, target);
        while (jump.B.Count < site.Bytes.Length) jump.E(0x90);
        return jump.Done(site.Bytes.Length);
    }

    static byte[] BuildGridWriterProbe(uint code, uint state, int index, GridWriterSite site, bool continuous = false)
    {
        uint stats = state + (uint)(GridAuditWrites + index * GridAuditSiteBytes);
        var a = new Asm(code);
        a.E(0x9C);
        if (!continuous)
        {
            a.E(0x83, 0x3D); a.D(state); a.E(0);
            a.J(0x74, "stock");
        }
        a.E(0xF0, 0xFF, 0x05); a.D(state + 16);
        if (!continuous)
        {
            a.E(0x83, 0x3D); a.D(state); a.E(0);
            a.J(0x74, "disarmed");
        }
        a.E(0xF0, 0xFF, 0x05); a.D(state + 20);
        a.E(site.Bytes.Take(site.StoreLength).ToArray());
        a.E(0x60, 0xF0, 0xFF, 0x05); a.D(stats);
        a.E(0x64, 0x8B, 0x15); a.D(0x24);
        a.E(0xB9); a.D(stats + 8);
        a.E(0xBB); a.D(GridAuditThreadSlots);
        a.L("slot");
        a.E(0x39, 0x11);
        a.J(0x74, "increment");
        a.E(0x33, 0xC0, 0xF0, 0x0F, 0xB1, 0x11);
        a.J(0x74, "increment");
        a.E(0x39, 0xD0);
        a.J(0x74, "increment");
        a.E(0x83, 0xC1, 8, 0x4B);
        a.J(0x75, "slot");
        a.E(0xF0, 0xFF, 0x05); a.D(stats + 4);
        a.J(0xEB, "recorded");
        a.L("increment");
        a.E(0xF0, 0xFF, 0x41, 4);
        a.L("recorded");
        a.E(0x61, 0xF0, 0xFF, 0x0D); a.D(state + 16);
        if (!continuous)
        {
            a.J(0xEB, "tail");
            a.L("disarmed");
            a.E(0xF0, 0xFF, 0x0D); a.D(state + 16);
            a.L("stock");
            a.E(site.Bytes.Take(site.StoreLength).ToArray());
            a.L("tail");
        }
        a.E(0x9D);
        EmitGridWriterTail(a, site);
        return a.Done(0x100);
    }

    static byte[] BuildGridScopeWriterProbe(uint code, uint data, uint stats, GridWriterSite site, uint memo = 0,
        bool qualifiedMemo = false)
    {
        var a = new Asm(code);
        if (memo != 0)
        {
            a.E(0x9C, 0xF0, 0xFF, 0x05); a.D(memo + GridMemoWriters);
            EmitMemoEpoch(a, data, memo);
            if (qualifiedMemo) EmitMemoForeignFuse(a, memo);
            a.E(0x9D);
            a.E(site.Bytes.Take(site.StoreLength).ToArray());
            a.E(0x9C, 0xF0, 0xFF, 0x0D); a.D(memo + GridMemoWriters);
            a.E(0x9D);
            EmitGridWriterTail(a, site);
            return a.Done(0x100);
        }
        a.E(0x9C, 0x50, 0xA1); a.D(data + GridScopeOwner);
        a.E(0x85, 0xC0);
        a.J(0x74, "outside");
        a.E(0xF0, 0xFF, 0x05); a.D(data + GridScopeWrites);
        a.E(0x64, 0x3B, 0x05); a.D(0x24);
        a.J(0x75, "foreign");
        a.E(0xF0, 0xFF, 0x05); a.D(stats + 4);
        a.J(0xEB, "stock");
        a.L("foreign");
        a.E(0xF0, 0xFF, 0x05); a.D(stats + 8);
        a.J(0xEB, "stock");
        a.L("outside");
        a.E(0xF0, 0xFF, 0x05); a.D(stats);
        a.L("stock");
        a.E(0x58, 0x9D);
        a.E(site.Bytes.Take(site.StoreLength).ToArray());
        EmitGridWriterTail(a, site);
        return a.Done(0x100);
    }

    static void EmitGridWriterTail(Asm a, GridWriterSite site)
    {
        if (site.Branch != 0) a.J(0x74, "branch");
        a.E(site.Bytes.Skip(site.StoreLength + (site.Branch == 0 ? 0 : 2)).ToArray());
        a.Rel(0xE9, site.Address + (uint)site.Bytes.Length);
        if (site.Branch != 0)
        {
            a.L("branch");
            a.Rel(0xE9, site.Branch);
        }
    }

    static uint InstallGridStrideTrial(byte[] file, IntPtr control, bool prefetch = false, uint scope = 0,
        bool gap = false, int repeatOffset = 0, bool guardedShadow = false, bool qualifiedMemo = false,
        bool activeMemo = false)
    {
        var image = MapImage(file);
        if (!image.Skip((int)(GridQueryEntry - ImageBase)).Take(GridQueryLength)
                  .SequenceEqual(Read(IntPtr.Zero, GridQueryEntry, GridQueryLength)) ||
            !image.Skip((int)(GridQueryLayerGetter - ImageBase)).Take(7)
                  .SequenceEqual(Read(IntPtr.Zero, GridQueryLayerGetter, 7)))
            throw new InvalidOperationException("Live grid stride trial site differs from the verified build.");
        var code = Alloc(IntPtr.Zero, 4096);
        if (code == IntPtr.Zero) throw new InvalidOperationException("Could not allocate grid stride trial code.");
        uint va = unchecked((uint)code.ToInt32());
        Write(IntPtr.Zero, va, BuildGridStrideTrial(va, unchecked((uint)control.ToInt32()),
            GridQueryStockWalk, GridQueryStockHit, GridQueryNextCell, GridQueryExit, prefetch, scope, gap,
            repeatOffset, guardedShadow, qualifiedMemo, activeMemo));
        var jump = new Asm(GridQueryLookup);
        jump.Rel(0xE9, va);
        jump.E(0x90, 0x90);
        FlushCode(IntPtr.Zero);
        Write(IntPtr.Zero, GridQueryLookup, jump.Done(7));
        FlushCode(IntPtr.Zero);
        return va;
    }

    static void InstallGridRateCounters(byte[] file, IntPtr counters, bool scope, GridWriterSite[] writerSites,
        int guardedMemoOffset = 0, uint pathReader = 0, bool replayOnly = false)
    {
        var image = MapImage(file);
        var entry = image.Skip((int)(GridQueryEntry - ImageBase)).Take(8).ToArray();
        var compare = image.Skip((int)(GridCompareCall - ImageBase)).Take(5);
        if (entry.Length != 8 || !entry.SequenceEqual(Read(IntPtr.Zero, GridQueryEntry, 8)) ||
            CallTarget(image, GridCompareCall) != GridCompareTarget ||
            !compare.SequenceEqual(Read(IntPtr.Zero, GridCompareCall, 5)))
            throw new InvalidOperationException("Live grid rate sites differ from the verified build.");
        if (scope && (CallTarget(image, GridPairDispatchCall) != GridPairDispatchTarget ||
            !image.Skip((int)(GridPairDispatchCall - ImageBase)).Take(5)
                  .SequenceEqual(Read(IntPtr.Zero, GridPairDispatchCall, 5))))
            throw new InvalidOperationException("Live pair dispatch site differs from the verified build.");
        if (replayOnly)
            foreach (var site in new[] { Tuple.Create(0x625D80u, 0x10C), Tuple.Create(LocalReplayEof, 0x1D),
                         Tuple.Create(LocalReplayChunk, 0x43), Tuple.Create(0x93B330u, 0x70) })
                if (!image.Skip((int)(site.Item1 - ImageBase)).Take(site.Item2)
                          .SequenceEqual(Read(IntPtr.Zero, site.Item1, site.Item2)))
                    throw new InvalidOperationException("Live trainer replay loader differs from the verified build.");
        if (writerSites.Length != 0)
            foreach (var writer in writerSites)
                if (!image.Skip((int)(writer.Address - ImageBase)).Take(writer.Bytes.Length).SequenceEqual(writer.Bytes) ||
                    !Read(IntPtr.Zero, writer.Address, writer.Bytes.Length).SequenceEqual(writer.Bytes))
                    throw new InvalidOperationException("Live scope writer differs from the verified build.");

        const int pathOffset = 0x280, writerOffset = 0x400, writerStride = 0x100;
        var code = Alloc(IntPtr.Zero, writerOffset + writerStride * writerSites.Length);
        if (code == IntPtr.Zero) throw new InvalidOperationException("Could not allocate grid rate stubs.");
        uint va = unchecked((uint)code.ToInt32()), data = unchecked((uint)counters.ToInt32());
        uint memo = guardedMemoOffset == 0 ? 0 : data + (uint)guardedMemoOffset;
        uint pathGate = pathReader == 0 ? 0 : va + pathOffset;
        if (pathGate != 0)
            Write(IntPtr.Zero, pathGate, BuildMemoPathGate(pathGate, pathReader, GridMemoPathGlobal, GridMemoPathVtable));
        if (!replayOnly)
        {
            Write(IntPtr.Zero, va, BuildGridRateEntry(va, data, entry, GridQueryEntry + 8));
            Write(IntPtr.Zero, va + 0x40, BuildGridRateEntry(va + 0x40, data + 4, new byte[0], GridCompareTarget,
                scope ? data + GridScopeOwner : 0));
        }
        if (scope) Write(IntPtr.Zero, va + 0x80, BuildGridRateScope(va + 0x80, data + GridScopeOwner,
            GridPairDispatchTarget, GridPairDispatchCall + 5, writerSites.Length != 0, memo, pathGate,
            replayOnly ? LocalReplaySession : 0));
        for (int i = 0; i < writerSites.Length; i++)
        {
            uint stub = va + (uint)(writerOffset + i * writerStride);
            Write(IntPtr.Zero, stub, BuildGridScopeWriterProbe(stub, data,
                data + (uint)(GridScopeWriterStats + i * GridScopeWriterSize), writerSites[i], memo, pathGate != 0));
        }
        var queryJump = new Asm(GridQueryEntry);
        queryJump.Rel(0xE9, va);
        queryJump.E(0x90, 0x90, 0x90);
        var compareCall = new Asm(GridCompareCall);
        compareCall.Rel(0xE8, va + 0x40);
        FlushCode(IntPtr.Zero);
        if (!replayOnly)
        {
            Write(IntPtr.Zero, GridQueryEntry, queryJump.Done(8));
            Write(IntPtr.Zero, GridCompareCall, compareCall.Done(5));
        }
        if (scope)
        {
            var scopeJump = new Asm(GridPairDispatchCall);
            scopeJump.Rel(0xE9, va + 0x80);
            Write(IntPtr.Zero, GridPairDispatchCall, scopeJump.Done(5));
        }
        for (int i = 0; i < writerSites.Length; i++)
            Write(IntPtr.Zero, writerSites[i].Address,
                BuildGridWriterJump(writerSites[i], va + (uint)(writerOffset + i * writerStride)));
        FlushCode(IntPtr.Zero);
    }

    static byte[] BuildGridRateEntry(uint code, uint counter, byte[] original, uint target, uint owner = 0)
    {
        var a = new Asm(code);
        a.E(0x9C, 0xF0, 0xFF, 0x05); a.D(counter);
        if (owner != 0)
        {
            a.E(0x50, 0x64, 0xA1); a.D(0x24);
            a.E(0x3B, 0x05); a.D(owner);
            a.J(0x75, "unowned");
            a.E(0xF0, 0xFF, 0x05); a.D(owner + 4);
            a.L("unowned");
            a.E(0x58);
        }
        a.E(0x9D);
        a.E(original);
        a.Rel(0xE9, target);
        return a.Done(0x40);
    }

    static byte[] BuildGridRateScope(uint code, uint owner, uint target, uint resume, bool scopeWrites = false,
        uint memo = 0, uint pathGate = 0, uint replaySession = 0)
    {
        uint data = owner - GridScopeOwner;
        var a = new Asm(code);
        a.E(0x9C, 0x50, 0x52, 0x31, 0xC0, 0x64, 0x8B, 0x15); a.D(0x24);
        if (pathGate != 0) EmitMemoForeignFuse(a, memo);
        a.E(0xF0, 0x0F, 0xB1, 0x15); a.D(owner);
        a.J(0x75, "busy");
        a.E(0xF0, 0xFF, 0x05); a.D(owner + 8);
        if (memo != 0) EmitMemoWrapFuse(a, memo, "scopeNonzero");
        if (scopeWrites)
        {
            a.E(0xA1); a.D(data + GridScopeWrites);
            a.E(0xA3); a.D(data + GridScopeStartWrites);
            if (memo != 0)
            {
                // A writer already in flight can finish without changing the entry epoch again.
                if (pathGate != 0)
                {
                    a.E(0xC6, 0x05); a.D(memo + GridMemoScopeBlocked); a.E(1);
                    a.E(0x83, 0x3D); a.D(memo + GridMemoPhase); a.E(1);
                    a.J(0x75, "pathChecked");
                    a.E(0x83, 0x3D); a.D(memo + GridRepeatArmed); a.E(1);
                    a.J(0x75, "pathChecked");
                    if (replaySession != 0)
                        EmitLocalReplayGuard(a, replaySession, LocalReplayEof, LocalReplayChunk, "pathChecked");
                    a.Rel(0xE8, pathGate);
                    a.E(0x85, 0xC0);
                    a.J(0x74, "badPath");
                    a.E(0x83, 0x3D); a.D(memo + GridMemoWriters); a.E(0);
                    a.J(0x75, "pathChecked");
                    a.E(0xC6, 0x05); a.D(memo + GridMemoScopeBlocked); a.E(0);
                    a.E(0xF0, 0xFF, 0x05); a.D(memo + GridMemoQualifiedScopes);
                    a.J(0xEB, "pathChecked");
                    a.L("badPath");
                    EmitMemoFuse(a, memo, GridMemoPathUnknown);
                    a.L("pathChecked");
                }
                else
                {
                    a.E(0x83, 0x3D); a.D(memo + GridMemoWriters); a.E(0);
                    a.E(0x0F, 0x95, 0x05); a.D(memo + GridMemoScopeBlocked);
                }
            }
            a.E(0xA1); a.D(owner + 4);
            a.E(0xA3); a.D(data + GridScopeStartQueries);
        }
        a.E(0x5A, 0x58, 0x9D);
        // Entered by a jump at the stock call site, so the target sees the stock stack layout.
        a.Rel(0xE8, target);
        if (scopeWrites)
        {
            a.E(0x9C, 0x50, 0xA1); a.D(data + GridScopeWrites);
            a.E(0x3B, 0x05); a.D(data + GridScopeStartWrites);
            a.J(0x74, "clean");
            a.E(0xF0, 0xFF, 0x05); a.D(data + GridScopeDirty);
            a.E(0xA1); a.D(owner + 4);
            a.E(0x3B, 0x05); a.D(data + GridScopeStartQueries);
            a.J(0x74, "clean");
            a.E(0xF0, 0xFF, 0x05); a.D(data + GridScopeDirtyQueries);
            a.L("clean");
            a.E(0x58, 0x9D);
        }
        a.E(0xC7, 0x05); a.D(owner); a.D(0);
        a.Rel(0xE9, resume);
        a.L("busy");
        a.E(0xF0, 0xFF, 0x05); a.D(owner + 12);
        if (memo != 0) EmitMemoDisarm(a, memo);
        a.E(0x5A, 0x58, 0x9D);
        a.Rel(0xE8, target);
        a.Rel(0xE9, resume);
        return a.Done(replaySession == 0 ? 0x180 : 0x200);
    }

    const int GridIntervalHeader = 8, GridIntervalWords = 5, GridIntervalStubBytes = 0x100;
    static readonly uint[,] GridIntervalCalls = {
        { GridPairDispatchCall, GridPairDispatchTarget },
        { 0x6AA466, 0x6A77C0 }, { 0x6AE150, 0x6A77C0 },
        { 0x69D5FD, 0x6982C0 }, { 0x69D61D, 0x6982C0 },
        { 0x6A0990, 0x6982C0 }, { 0x6A09A4, 0x6982C0 },
        { 0x6B1C4B, 0x6982C0 }, { 0x6B1D65, 0x6982C0 }, { 0x6B1E02, 0x6982C0 },
        { 0x695E6A, 0x694DE0 }, { 0x6A54CF, 0x694DE0 }, { 0x6A54C5, 0x695860 },
        { 0x699BFA, 0x694C80 }, { 0x69F218, 0x694C80 },
        { 0x694C28, 0x6916E0 }, { 0x698514, 0x6916E0 }, { 0x6A79C0, 0x6916E0 },
        { 0x6B0923, 0x6ADA80 }, { 0x6B4BE6, 0x6ADA80 },
        { 0x623CB1, 0x6ADB10 }, { 0x6B4F73, 0x6B4B70 }
    };
    static readonly GridWriterSite[] GridIntervalStores = GridMemoWitnessSites.Where(
        site => site.Address == 0x403601 || site.Address == 0x628D7F).ToArray();
    static int GridIntervalSiteCount { get { return GridIntervalCalls.GetLength(0) + GridIntervalStores.Length; } }

    static uint GridIntervalAddress(int index)
    {
        int calls = GridIntervalCalls.GetLength(0);
        return index < calls ? GridIntervalCalls[index, 0] : GridIntervalStores[index - calls].Address;
    }

    static byte[] BuildGridInterval(uint code, uint resume, uint target, byte[] store,
        uint active, uint opposite, uint state, uint memoScope = 0, uint memo = 0, bool qualifiedMemo = false)
    {
        var a = new Asm(code);
        a.E(0x9C, 0x50, 0x52);                         // flags, EAX, EDX
        a.E(0xF0, 0xFF, 0x05); a.D(active);
        if (memo != 0) EmitMemoEpoch(a, memoScope, memo);
        if (qualifiedMemo) EmitMemoForeignFuse(a, memo);
        a.E(0xF0, 0xFF, 0x05); a.D(state);              // entries
        a.E(0x83, 0x3D); a.D(opposite); a.E(0);
        a.J(0x74, "tid");
        a.E(0xF0, 0xFF, 0x05); a.D(state + 8);          // opposite active on entry
        a.L("tid");
        a.E(0x31, 0xC0, 0x64, 0x8B, 0x15); a.D(0x24);
        a.E(0xF0, 0x0F, 0xB1, 0x15); a.D(state + 12);  // first caller TID
        a.J(0x74, "original");
        a.E(0x39, 0xD0);
        a.J(0x74, "original");
        a.E(0xF0, 0xFF, 0x05); a.D(state + 16);         // other TID
        a.L("original");
        a.E(0x5A, 0x58, 0x9D);
        // The patch jumps from the original call site; push exactly one return address.
        if (store == null) a.Rel(0xE8, target);
        else a.E(store);
        a.E(0x9C, 0xF0, 0xFF, 0x05); a.D(state + 4);    // normal returns
        a.E(0xF0, 0xFF, 0x0D); a.D(active);
        a.E(0x9D);
        a.Rel(0xE9, resume);
        return a.Done(GridIntervalStubBytes);
    }

    static IntPtr InstallGridIntervals(byte[] file, uint memoScope = 0, uint memo = 0, bool qualifiedMemo = false)
    {
        var image = MapImage(file);
        int calls = GridIntervalCalls.GetLength(0), count = GridIntervalSiteCount;
        var originals = new byte[count][];
        var addresses = new uint[count];
        for (int i = 0; i < count; i++)
        {
            uint site = GridIntervalAddress(i);
            if (memo != 0 && i == 0) continue; // The memo scope already wraps dispatch.
            byte[] original = i < calls ? image.Skip((int)(site - ImageBase)).Take(5).ToArray()
                : GridIntervalStores[i - calls].Bytes;
            if (memo != 0 && site == 0x403601)
            {
                site = 0x4035F9;
                original = new byte[] { 0x8B,1, 0x8B,0x10, 0x6A,1, 0xFF,0xD2,
                                        0x89,0x2D,0x30,0x3E,0xCE,0 };
            }
            if ((i < calls && CallTarget(image, site) != GridIntervalCalls[i, 1]) ||
                !image.Skip((int)(site - ImageBase)).Take(original.Length).SequenceEqual(original) ||
                !Read(IntPtr.Zero, site, original.Length).SequenceEqual(original))
                throw new InvalidOperationException(string.Format("Grid interval site differs at 0x{0:X}.", site));
            originals[i] = original;
            addresses[i] = site;
        }
        var state = VirtualAlloc(IntPtr.Zero, (UIntPtr)(GridIntervalHeader + 4 * GridIntervalWords * count),
            MEM_COMMIT | MEM_RESERVE, 0x04);
        var code = Alloc(IntPtr.Zero, GridIntervalStubBytes * count);
        if (state == IntPtr.Zero || code == IntPtr.Zero)
            throw new InvalidOperationException("Could not allocate grid interval observer.");
        uint data = unchecked((uint)state.ToInt32()), va = unchecked((uint)code.ToInt32());
        var replacements = new byte[count][];
        for (int i = 0; i < count; i++)
        {
            if (originals[i] == null) continue;
            uint site = addresses[i], stub = va + (uint)(GridIntervalStubBytes * i);
            uint slot = data + (uint)(GridIntervalHeader + 4 * GridIntervalWords * i);
            Write(IntPtr.Zero, stub, BuildGridInterval(stub, site + (uint)originals[i].Length,
                i < calls ? GridIntervalCalls[i, 1] : 0, i < calls ? null : originals[i],
                memo != 0 ? memo + GridMemoWriters : i == 0 ? data : data + 4,
                i == 0 ? data + 4 : data, slot, memoScope, memo, qualifiedMemo));
            var jump = new Asm(site);
            jump.Rel(0xE9, stub);
            while (jump.B.Count < originals[i].Length) jump.E(0x90);
            replacements[i] = jump.Done(originals[i].Length);
        }
        FlushCode(IntPtr.Zero);
        int installed = 0;
        try
        {
            for (; installed < count; installed++)
                if (replacements[installed] != null)
                    Write(IntPtr.Zero, addresses[installed], replacements[installed]);
        }
        catch
        {
            for (int i = installed - 1; i >= 0; i--)
                if (originals[i] != null) Write(IntPtr.Zero, addresses[i], originals[i]);
            throw;
        }
        finally { FlushCode(IntPtr.Zero); }
        return state;
    }

    static byte[] BuildGridStrideTrial(uint code, uint control, uint stock, uint hit, uint miss, uint exit,
        bool prefetch = false, uint scope = 0, bool gap = false, int repeatOffset = 0, bool guardedShadow = false,
        bool qualifiedMemo = false, bool activeMemo = false, uint activeCaller = GridMemoPolygonCaller,
        uint releaseArm = 0, uint exact = 0, uint exactCode = 0, uint profile = 0, uint profileCode = 0,
        Action<string, uint, uint> profileRange = null)
    {
        uint normalWalk = prefetch || gap ? 0x80u : 0x40u, earlyWalk = normalWalk + 0x80;
        uint prefetchWalk = earlyWalk + 0x80;
        const uint gapWalk = 0x200, repeatGate = 0x300, repeatWalk = 0x400, repeatRecord = 0x500;
        var a = new Asm(code);
        a.E(0x8B, 0x54, 0x24, 0x5C, 0x8B, 0x4A, 4);
        if (releaseArm != 0)
        {
            a.E(0x83, 0x3D); a.D(releaseArm); a.E(1);
            a.J(0x75, "stock");
        }
        a.E(0x8B, 0x15); a.D(control);
        a.E(0x83, 0xFA, 1);
        a.J(0x74, "stride");
        a.E(0x83, 0xFA, 2);
        a.J(0x74, "early");
        if (prefetch)
        {
            a.E(0x83, 0xFA, GridStridePrefetchVariant);
            a.J(0x74, "prefetch");
        }
        if (gap)
        {
            a.E(0x83, 0xFA, GridStrideGapVariant);
            a.J(0x74, "gapWalk");
        }
        if (releaseArm != 0) a.L("stock");
        a.E(0x8B, 0x54, 0x24, 0x5C);
        a.Rel(0xE9, stock);
        a.L("stride");
        a.Rel(0xE9, code + normalWalk);
        a.L("early");
        a.Rel(0xE9, code + (scope != 0 && !gap ? repeatGate : earlyWalk));
        if (prefetch)
        {
            a.L("prefetch");
            a.Rel(0xE9, code + prefetchWalk);
        }
        if (gap)
        {
            a.L("gapWalk");
            a.Rel(0xE9, code + (scope != 0 ? repeatGate : gapWalk));
        }
        var result = new byte[scope != 0 ? repeatRecord + 0x180 : gap ? gapWalk + 0x100 : prefetch ? prefetchWalk + 0x80 : prefetchWalk];
        a.Done((int)normalWalk).CopyTo(result, 0);
        BuildGridStrideWalk(code + normalWalk, miss, hit, false).CopyTo(result, normalWalk);
        BuildGridStrideWalk(code + earlyWalk, miss, exit, true).CopyTo(result, earlyWalk);
        if (prefetch)
            BuildGridStrideWalk(code + prefetchWalk, miss, exit, true, GridStridePrefetchDistance)
                .CopyTo(result, prefetchWalk);
        if (gap)
            BuildGridStrideWalk(code + gapWalk, miss, exit, true, gap: true, profile: profile,
                profileCode: profileCode, profileRange: profileRange).CopyTo(result, gapWalk);
        if (scope != 0)
        {
            uint counts = scope + (uint)repeatOffset, walk = code + repeatWalk, record = code + repeatRecord;
            if (activeMemo)
                BuildGridActiveMemo(code + repeatGate, scope, counts, code + gapWalk, miss, exit,
                    activeCaller, exact, exactCode, profile, profileCode, profileRange).CopyTo(result, repeatGate);
            else
            {
                BuildGridRepeatGate(code + repeatGate, scope, counts, code + (gap ? gapWalk : earlyWalk),
                    walk, gap ? GridMemoShadowSampleMask : GridRepeatSampleMask, guardedShadow, qualifiedMemo).CopyTo(result, repeatGate);
                BuildGridStrideWalk(walk, miss, exit, true, recorder: record, gap: gap).CopyTo(result, repeatWalk);
                BuildGridRepeatRecorder(record, scope, counts, positiveOnly: gap, guardedShadow: guardedShadow,
                    qualifiedMemo: qualifiedMemo).CopyTo(result, repeatRecord);
            }
        }
        return result;
    }

    static void EmitMemoDisarm(Asm a, uint memo)
    {
        a.E(0xC7, 0x05); a.D(memo + GridRepeatArmed); a.D(0);
    }

    static void EmitMemoFuse(Asm a, uint memo, byte reason)
    {
        EmitMemoDisarm(a, memo);
        a.E(0xF0, 0x83, 0x0D); a.D(memo + GridMemoFuseReasons); a.E(reason);
    }

    static void EmitMemoForeignFuse(Asm a, uint memo)
    {
        a.E(0x50, 0x64, 0xA1); a.D(0x24);
        a.E(0x3B, 0x05); a.D(memo + GridMemoMainTid);
        a.J(0x74, "memoMainThread");
        EmitMemoFuse(a, memo, GridMemoForeign);
        a.L("memoMainThread");
        a.E(0x58);
    }

    static byte[] BuildMemoPathGate(uint code, uint reader, uint root, uint vtable)
    {
        var a = new Asm(code);
        // Check via the kernel reader rather than dereferencing a retiring path/settings object.
        // Preserve ECX, EDX and the thread's last error around the Win32 calls.
        a.E(0x55, 0x8B, 0xEC, 0x51, 0x52, 0x64, 0xFF, 0x35); a.D(0x34);
        a.E(0x83, 0xEC, 0x44, 0xB8); a.D(root);
        EmitMemoSafeRead(a, reader, 0xB0, 4);
        a.E(0x8B, 0x45, 0xB0, 0x85, 0xC0);
        a.J(0x74, "noPath");
        EmitMemoSafeRead(a, reader, 0xB8, 0x38);
        a.E(0x81, 0x7D, 0xB8); a.D(vtable);
        a.J(0x75, "noPath");
        a.E(0x80, 0x7D, 0xEC, 0);
        a.J(0x75, "noPath");
        a.E(0x8B, 0x45, 0xE8, 0x85, 0xC0);
        a.J(0x74, "noPath");
        a.E(0x05); a.D(0x84);
        a.J(0x72, "noPath");
        EmitMemoSafeRead(a, reader, 0xF0, 1);
        a.E(0x80, 0x7D, 0xF0, 0);
        a.J(0x75, "noPath");
        a.E(0xB8); a.D(root);
        EmitMemoSafeRead(a, reader, 0xF0, 4);
        a.E(0x8B, 0x45, 0xB0, 0x3B, 0x45, 0xF0, 0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0);
        a.J(0xEB, "pathReturn");
        a.L("noPath");
        a.E(0x31, 0xC0);
        a.L("pathReturn");
        a.E(0x8D, 0x65, 0xF4, 0x64, 0x8F, 0x05); a.D(0x34);
        a.E(0x5A, 0x59, 0x5D, 0xC3);
        return a.Done(0x200);
    }

    static void EmitMemoSafeRead(Asm a, uint reader, byte output, byte size)
    {
        a.E(0x8D, 0x55, 0xB4, 0x52, 0x6A, size, 0x8D, 0x55, output, 0x52, 0x50, 0x6A, 0xFF, 0xB8);
        a.D(reader);
        a.E(0xFF, 0xD0, 0x85, 0xC0);
        a.J(0x74, "noPath");
        a.E(0x83, 0x7D, 0xB4, size);
        a.J(0x75, "noPath");
    }

    static void EmitMemoWrapFuse(Asm a, uint memo, string label)
    {
        a.J(0x75, label);
        EmitMemoDisarm(a, memo);
        a.L(label);
    }

    static void EmitMemoEpoch(Asm a, uint scope, uint memo)
    {
        a.E(0xF0, 0xFF, 0x05); a.D(scope + GridScopeWrites);
        EmitMemoWrapFuse(a, memo, "epochNonzero");
    }

    static void EmitMemoGuard(Asm a, uint scope, uint counts, string fail)
    {
        a.E(0x80, 0x3D); a.D(counts + GridMemoScopeBlocked); a.E(0);
        a.J(0x75, fail);
        a.E(0x83, 0x3D); a.D(counts + GridMemoWriters); a.E(0);
        a.J(0x75, fail);
        a.E(0x8B, 0x15); a.D(scope + GridScopeWrites);
        a.E(0x3B, 0x15); a.D(scope + GridScopeStartWrites);
        a.J(0x75, fail);
    }

    const int GridProfileThunkSize = 0x100;
    const int GridProfileMemo = 0, GridProfileFill = 1, GridProfileCanary = 2, GridProfileOther = 3;

    static void EmitGridProfile(Asm a, uint code, uint state, uint thunks, int path,
        Action<string, uint, uint> range, uint mask = 65535)
    {
        if (state == 0) return;
        uint first = code + (uint)a.B.Count;
        a.E(0x9C, 0x83, 0x3D); a.D(state); a.E(1);
        string skip = "profileSkip" + path;
        a.J(0x75, skip);
        a.E(0xFF, 0x05); a.D(state + 4);
        a.E(0xF7, 0x05); a.D(state + 4); a.D(mask);
        a.J(0x75, skip);
        a.Rel(0xE8, thunks + (uint)(path * GridProfileThunkSize));
        a.L(skip);
        a.E(0x9D);
        if (range != null) range("observer", first, code + (uint)a.B.Count);
    }

    static byte[] BuildGridActiveMemo(uint code, uint scope, uint counts, uint normal, uint miss, uint exit,
        uint caller, uint exact = 0, uint exactCode = 0, uint profile = 0, uint profileCode = 0,
        Action<string, uint, uint> profileRange = null)
    {
        var a = new Asm(code);
        a.E(0x83, 0x3D); a.D(counts + GridMemoPhase); a.E(1);
        a.J(0x75, "normal");
        a.E(0x83, 0x3D); a.D(counts + GridRepeatArmed); a.E(1);
        a.J(0x75, "normal");
        a.E(0x81, 0x7C, 0x24, 0x48); a.D(caller);
        a.J(0x75, "normal");
        a.E(0x64, 0x8B, 0x15); a.D(0x24);
        a.E(0x3B, 0x15); a.D(scope + GridScopeOwner);
        a.J(0x75, "normal");
        a.E(0x3B, 0x15); a.D(counts + GridMemoMainTid);
        a.J(0x75, "normal");
        // The scope snapshots its writer epoch before the stock borrow and getter.
        EmitMemoGuard(a, scope, counts, "reject");
        a.E(0x53, 0x89, 0xCB, 0xC1, 0xEB, 16, 0x31, 0xCB, 0x89, 0xC2,
            0xC1, 0xEA, 4, 0x31, 0xD3, 0x69, 0xDB); a.D(0x9E3779B1);
        a.E(0xC1, 0xEB, 24, 0xC1, 0xE3, 4, 0x81, 0xC3); a.D(counts + GridRepeatHeader);
        a.E(0x8B, 0x15); a.D(scope + 16);
        a.E(0x39, 0x13);
        a.J(0x75, "fill");
        a.E(0x39, 0x43, 4);
        a.J(0x75, "fill");
        a.E(0x39, 0x4B, 8);
        a.J(0x75, "fill");
        a.E(0xF6, 0xC2, GridMemoActiveCanaryMask);
        a.J(0x74, "canary");
        EmitMemoGuard(a, scope, counts, "popReject");
        a.E(0x5B, 0x8B, 0x54, 0x24, 0x5C);
        a.E(0x83, 0x3D); a.D(counts + GridRepeatArmed); a.E(1);
        a.J(0x75, "normal");
        EmitGridProfile(a, code, profile, profileCode, GridProfileMemo, profileRange);
        a.E(0xC6, 0x42, 8, 1);
        a.E(0xFF, 0x05); a.D(counts + GridMemoActiveHits);
        a.Rel(0xE9, exit);
        a.L("popReject");
        a.E(0x5B);
        a.L("reject");
        a.E(0xFF, 0x05); a.D(counts + GridMemoRejected);
        a.L("normal");
        a.Rel(0xE9, normal);

        a.L("fill");
        EmitGridProfile(a, code, profile, profileCode, GridProfileFill, profileRange);
        a.E(0x50);
        if (exact != 0)
        {
            a.E(0xF6, 0x05); a.D(exact + GridExactMode); a.E(1);
            a.J(0x74, "fillWalk");
            a.Rel(0xE8, exactCode);
            a.E(0x83, 0xFA, 1);
            a.J(0x74, "fillHit");
            a.E(0x83, 0xFA, 2);
            a.J(0x74, "fillMiss");
            a.L("fillWalk");
        }
        uint fillStart = code + (uint)a.B.Count;
        EmitGridGapWalk(a, GridStrideGapSteps, GridStrideMaxGap, "fillHit", "fillMiss");
        if (profileRange != null) profileRange("walk-fill", fillStart, code + (uint)a.B.Count);
        a.L("fillMiss");
        a.E(0x58, 0x5B);
        a.J(0xEB, "miss");
        a.L("fillHit");
        EmitMemoGuard(a, scope, counts, "fillWithoutPublish");
        a.E(0x8B, 0x04, 0x24, 0x89, 0x43, 4, 0x89, 0x4B, 8, 0x8B, 0x15); a.D(scope + 16);
        a.E(0x89, 0x13);
        a.L("fillWithoutPublish");
        a.E(0x58, 0x5B);
        a.J(0xEB, "hit");

        a.L("canary");
        a.E(0x5B);
        EmitGridProfile(a, code, profile, profileCode, GridProfileCanary, profileRange);
        uint canaryStart = code + (uint)a.B.Count;
        EmitGridGapWalk(a, GridStrideGapSteps, GridStrideMaxGap, "canaryHit", "canaryMiss", tag: "canary");
        if (profileRange != null) profileRange("walk-canary", canaryStart, code + (uint)a.B.Count);
        a.L("canaryHit");
        a.E(0xFF, 0x05); a.D(counts + GridMemoActiveVerified);
        a.L("hit");
        a.E(0x8B, 0x54, 0x24, 0x5C, 0xC6, 0x42, 8, 1);
        a.Rel(0xE9, exit);
        a.L("canaryMiss");
        a.E(0xFF, 0x05); a.D(counts + 8);
        EmitMemoFuse(a, counts, GridMemoCanaryMismatch);
        a.L("miss");
        a.E(0x31, 0xC0, 0x8B, 0x54, 0x24, 0x5C);
        a.Rel(0xE9, miss);
        byte[] bytes = a.Done(0x380);
        if (profileRange != null) profileRange("memo-program", code, code + (uint)bytes.Length);
        return bytes;
    }

    // EAX=head, ECX=id; all registers except EDX are preserved. EDX=0/1/2:
    // incumbent traversal, first-chain hit, or continue searching the remaining cells.
    static byte[] BuildGridExactIndex(uint code, uint index, uint scope, uint memo, uint reader)
    {
        var a = new Asm(code);
        Action<int> load = off => { a.E(0xA1); a.D(index + (uint)off); };
        Action<int> save = off => { a.E(0xA3); a.D(index + (uint)off); };
        Action<int> inc = off => { a.E(0xFF, 0x05); a.D(index + (uint)off); };
        Action<int, uint> put = (off, value) => { a.E(0xC7, 0x05); a.D(index + (uint)off); a.D(value); };
        Action<int, byte> cmp = (off, value) => { a.E(0x83, 0x3D); a.D(index + (uint)off); a.E(value); };
        Action slot = () => {
            // Use an inline copy for build and probe; both share the same stamped open addressing.
            a.E(0x69, 0xF9); a.D(0x9E3779B1);
            a.E(0xC1, 0xEF, 21, 0xC1, 0xE7, 3, 0xBA); a.D(64);
        };
        // Locals: 12-byte node, bytes read, saved Win32 LastError; then PUSHAD.
        a.E(0x60, 0x83, 0xEC, 20, 0x31, 0xDB);
        cmp(GridExactFuse, 0);
        a.J(0x75, "ret");
        a.E(0x8B, 0x2D); a.D(index + GridExactMode);
        a.E(0xF7, 0xC5); a.D(1);
        a.J(0x74, "ret");
        a.E(0x8B, 0x74, 0x24, 48, 0xA1); a.D(scope + 16);
        a.E(0x39, 0x05); a.D(index + GridExactScope);
        a.J(0x75, "resetScope");
        a.E(0x39, 0x2D); a.D(index + GridExactToken);
        a.J(0x74, "checkHead");
        a.L("resetScope");
        save(GridExactScope);
        a.E(0x89, 0x2D); a.D(index + GridExactToken);
        put(GridExactStage, 0);
        a.E(0x89, 0x35); a.D(index + GridExactHead);
        a.L("checkHead");
        a.E(0x39, 0x35); a.D(index + GridExactHead);
        a.J(0x74, "checkStage");
        cmp(GridExactStage, 5);
        a.J(0x73, "ret");
        a.E(0x89, 0x35); a.D(index + GridExactHead);
        put(GridExactStage, 0);
        a.L("checkStage");
        load(GridExactStage);
        a.E(0x83, 0xF8, 5);
        a.J(0x74, "probe");
        a.J(0x77, "ret");
        a.E(0x83, 0xF8, 4);
        a.J(0x74, "build");
        inc(GridExactStage);
        a.J(0xEB, "ret");
        a.L("build");
        put(GridExactStage, 6); // At most one attempted build within a dispatch and mode.
        inc(GridExactStamp);
        a.J(0x74, "stampWrap");
        a.E(0x64, 0xA1); a.D(0x34);
        a.E(0x89, 0x44, 0x24, 16);
        a.L("node");
        EmitMemoGuard(a, scope, memo, "buildReject");
        a.E(0x81, 0xFB); a.D(1024);
        a.J(0x73, "buildReject");
        // Reading the complete suffix can go beyond the incumbent's first match.
        // A checked copy avoids introducing an unchecked speculative dereference.
        a.E(0x8D, 0x44, 0x24, 12, 0x50, 0x6A, 12, 0x8D, 0x44, 0x24, 8,
            0x50, 0x56, 0x6A, 0xFF, 0xB8); a.D(reader);
        a.E(0xFF, 0xD0, 0x85, 0xC0);
        a.J(0x74, "readFail");
        a.E(0x83, 0x7C, 0x24, 12, 12);
        a.J(0x75, "readFail");
        a.E(0x8B, 0x4C, 0x24, 8);
        slot();
        load(GridExactStamp);
        a.L("insertSlot");
        a.E(0x39, 0x87); a.D(index + GridExactTable + 4);
        a.J(0x75, "insert");
        a.E(0x39, 0x8F); a.D(index + GridExactTable);
        a.J(0x74, "next");
        a.E(0x83, 0xC7, 8, 0x81, 0xE7); a.D((GridExactCapacity - 1) * 8);
        a.E(0x4A);
        a.J(0x75, "insertSlot");
        a.J(0xEB, "buildReject");
        a.L("insert");
        a.E(0x89, 0x8F); a.D(index + GridExactTable);
        a.E(0x89, 0x87); a.D(index + GridExactTable + 4);
        a.L("next");
        a.E(0x43, 0x8B, 0x34, 0x24, 0x85, 0xF6);
        a.J(0x75, "node");
        EmitMemoGuard(a, scope, memo, "buildReject");
        a.E(0x8B, 0x44, 0x24, 16, 0x64, 0xA3); a.D(0x34);
        put(GridExactStage, 5);
        inc(GridExactBuilds);
        a.L("probe");
        a.E(0x8B, 0x4C, 0x24, 44);
        slot();
        load(GridExactStamp);
        a.L("probeSlot");
        a.E(0x39, 0x87); a.D(index + GridExactTable + 4);
        a.J(0x75, "miss");
        a.E(0x39, 0x8F); a.D(index + GridExactTable);
        a.J(0x74, "hit");
        a.E(0x83, 0xC7, 8, 0x81, 0xE7); a.D((GridExactCapacity - 1) * 8);
        a.E(0x4A);
        a.J(0x75, "probeSlot");
        a.J(0xEB, "reject");
        a.L("miss");
        a.E(0xBB); a.D(2);
        a.J(0xEB, "sample");
        a.L("hit");
        a.E(0xBB); a.D(1);
        a.L("sample");
        inc(GridExactSamples);
        a.E(0xF6, 0x05); a.D(index + GridExactSamples); a.E(GridExactCanaryMask);
        a.J(0x75, "commit");
        a.E(0x8B, 0x44, 0x24, 48);
        EmitGridGapWalk(a, GridStrideGapSteps, GridStrideMaxGap, "verifyHit", "verifyMiss");
        a.L("verifyHit");
        a.E(0x83, 0xFB, 1);
        a.J(0x75, "mismatch");
        a.J(0xEB, "verified");
        a.L("verifyMiss");
        a.E(0x83, 0xFB, 2);
        a.J(0x75, "mismatch");
        a.L("verified");
        inc(GridExactCanaries);
        a.L("commit");
        EmitMemoGuard(a, scope, memo, "reject");
        a.E(0x83, 0x3D); a.D(memo + GridRepeatArmed); a.E(1);
        a.J(0x75, "reject");
        a.E(0x39, 0x2D); a.D(index + GridExactMode);
        a.J(0x75, "reject");
        a.E(0x83, 0xFB, 1);
        a.J(0x75, "countMiss");
        inc(GridExactHits);
        a.J(0xEB, "ret");
        a.L("countMiss");
        inc(GridExactMisses);
        a.J(0xEB, "ret");
        a.L("mismatch");
        put(GridExactFuse, 1);
        a.J(0xEB, "reject");
        a.L("stampWrap");
        put(GridExactFuse, 2);
        a.J(0xEB, "reject");
        a.L("readFail");
        put(GridExactFuse, 3);
        a.L("buildReject");
        a.E(0x8B, 0x44, 0x24, 16, 0x64, 0xA3); a.D(0x34);
        a.L("reject");
        inc(GridExactRejects);
        a.E(0x31, 0xDB);
        a.L("ret");
        a.E(0x89, 0x5C, 0x24, 40, 0x83, 0xC4, 20, 0x61, 0xC3);
        return a.Done(0x800);
    }

    static byte[] BuildGridRepeatGate(uint code, uint scope, uint counts, uint normal, uint trace, int sampleMask,
        bool guardedShadow = false, bool qualifiedMemo = false)
    {
        var a = new Asm(code);
        a.E(0xF6, 0x05); a.D(scope + 16); a.E((byte)sampleMask);
        a.J(0x75, "normal");
        a.E(0x83, 0x3D); a.D(counts + GridRepeatArmed); a.E(0);
        a.J(0x74, "normal");
        if (qualifiedMemo)
        {
            a.E(0x83, 0x3D); a.D(counts + GridMemoPhase); a.E(1);
            a.J(0x75, "normal");
        }
        a.E(0x64, 0x8B, 0x15); a.D(0x24);
        a.E(0x3B, 0x15); a.D(scope + GridScopeOwner);
        a.J(0x75, "normal");
        if (guardedShadow) EmitMemoGuard(a, scope, counts, "reject");
        a.E(0x50, 0x51, 0x53, 0x31, 0xDB); // save head, member, EBX; count visits in EBX
        a.Rel(0xE9, trace);
        if (guardedShadow)
        {
            a.L("reject");
            a.E(0xFF, 0x05); a.D(counts + GridMemoRejected);
        }
        a.L("normal");
        a.Rel(0xE9, normal);
        return a.Done(0x100);
    }

    static byte[] BuildGridRepeatRecorder(uint code, uint scope, uint counts, bool positiveOnly, bool guardedShadow = false,
        bool qualifiedMemo = false)
    {
        var a = new Asm(code);
        a.E(0x9C, 0x60);
        if (guardedShadow)
        {
            a.E(0x83, 0x3D); a.D(counts + GridRepeatArmed); a.E(0);
            a.J(0x74, "skip");
            if (qualifiedMemo)
            {
                a.E(0x83, 0x3D); a.D(counts + GridMemoPhase); a.E(1);
                a.J(0x75, "skip");
            }
            EmitMemoGuard(a, scope, counts, "reject");
            a.J(0xEB, "record");
            a.L("reject");
            a.E(0xFF, 0x05); a.D(counts + GridMemoRejected);
            a.L("skip");
            a.E(0x61, 0x9D, 0xC3);
            a.L("record");
        }
        a.E(0x8B, 0x74, 0x24, 52, 0x8B, 0x7C, 0x24, 48, 0x8B, 0x54, 0x24, 40);
        a.E(0x89, 0xDD); // preserve the current scan's visit count before loading the generation
        a.E(0x8B, 0x1D); a.D(scope + 16);
        a.E(0x39, 0x1D); a.D(counts + GridRepeatLastGeneration);
        a.J(0x74, "count");
        a.E(0x89, 0x1D); a.D(counts + GridRepeatLastGeneration);
        a.E(0xFF, 0x05); a.D(counts + 16);
        a.L("count");
        a.E(0xFF, 0x05); a.D(counts);
        a.E(0x01, 0x2D); a.D(counts + GridRepeatVisits);
        // Same full-key check and unsigned hash as DirectMemo in the offline replay.
        a.E(0x89, 0xF0, 0xC1, 0xE8, 4, 0x31, 0xF8, 0x89, 0xF9, 0xC1, 0xE9, 16, 0x31, 0xC8, 0x69, 0xC0);
        a.D(0x9E3779B1);
        a.E(0xC1, 0xE8, (byte)(positiveOnly ? 24 : 20), 0xC1, 0xE0, 4, 0x05); a.D(counts + GridRepeatHeader);
        a.E(0x39, 0x18);
        a.J(0x75, "put");
        a.E(0x39, 0x70, 4);
        a.J(0x75, "put");
        a.E(0x39, 0x78, 8);
        a.J(0x75, "put");
        a.E(0xFF, 0x05); a.D(counts + 4);
        a.E(0x39, 0x50, 12);
        a.J(0x74, "agree");
        a.E(0xFF, 0x05); a.D(counts + 8);
        if (guardedShadow) EmitMemoDisarm(a, counts);
        a.J(0xEB, guardedShadow ? "return" : "put");
        a.L("agree");
        a.E(0x01, 0x2D); a.D(counts + GridRepeatAgreedVisits);
        a.E(0x85, 0xD2);
        a.J(0x74, "put");
        a.E(0xFF, 0x05); a.D(counts + 12);
        a.E(0x01, 0x2D); a.D(counts + GridRepeatPositiveVisits);
        a.L("put");
        if (positiveOnly)
        {
            a.E(0x85, 0xD2);
            a.J(0x74, "return");
        }
        a.E(0x89, 0x18, 0x89, 0x70, 4, 0x89, 0x78, 8, 0x89, 0x50, 12);
        a.L("return");
        a.E(0x61, 0x9D, 0xC3);
        return a.Done(guardedShadow ? 0x180 : 0x100);
    }

    static byte[] BuildGridStrideWalk(uint code, uint miss, uint found, bool early, int prefetch = 0,
        uint recorder = 0, bool gap = false, uint profile = 0, uint profileCode = 0,
        Action<string, uint, uint> profileRange = null)
    {
        var a = new Asm(code);
        EmitGridProfile(a, code, profile, profileCode, GridProfileOther, profileRange);
        uint walkStart = code + (uint)a.B.Count;
        if (gap) EmitGridGapWalk(a, GridStrideGapSteps, GridStrideMaxGap, "hit", "miss", recorder != 0);
        else EmitStrideWalk(a, 2, "hit", "miss", prefetch, recorder != 0);
        if (profileRange != null) profileRange("walk-other", walkStart, code + (uint)a.B.Count);
        a.L("miss");
        if (recorder != 0)
        {
            a.E(0x6A, 0);
            a.Rel(0xE8, recorder);
            a.E(0x8D, 0x64, 0x24, 4, 0x5B, 0x8D, 0x64, 0x24, 8);
        }
        a.E(0x8B, 0xC2, 0x85, 0xC0, 0x8B, 0x54, 0x24, 0x5C);
        a.Rel(0xE9, miss);
        a.L("hit");
        if (recorder != 0)
        {
            a.E(0x6A, 1);
            a.Rel(0xE8, recorder);
            a.E(0x8D, 0x64, 0x24, 4, 0x5B, 0x8D, 0x64, 0x24, 8);
        }
        a.E(0x8B, 0x54, 0x24, 0x5C);
        // The remaining cells can only set this same flag. The stock epilogue returns zero.
        if (early) a.E(0xC6, 0x42, 8, 1);
        a.Rel(0xE9, found);
        return a.Done(recorder == 0 && !gap ? 128 : 256);
    }

    static void EmitGridGapWalk(Asm a, int steps, int maxGap, string hit, string miss, bool countVisits = false,
        string tag = "")
    {
        a.L("walk" + tag);
        for (int i = 0; i < steps; i++)
        {
            if (countVisits) a.E(0x43);
            a.E(0x39, 0x48, 8); // cmp [eax+8], ecx
            a.J(0x74, hit);
            a.E(0x8B, 0x10, 0x83, 0xC0, 0x80, 0x39, 0xC2);
            a.J(0x75, "gap" + tag);
        }
        a.J(0xEB, "walk" + tag);
        a.L("gap" + tag);
        // A valid node is above the null page, so its -128 prediction cannot be null.
        a.E(0x85, 0xD2);
        a.J(0x74, miss);
        for (int i = 2; i <= maxGap; i++)
        {
            a.E(0x83, 0xC0, 0x80, 0x39, 0xC2);
            a.J(0x74, "walk" + tag);
        }
        a.E(0x89, 0xD0);
        a.J(0xEB, "walk" + tag);
    }

    static void EmitStrideWalk(Asm a, int steps, string hit, string miss, int prefetch = 0, bool countVisits = false)
    {
        a.L("walk");
        // EAX follows the predicted address only when the one actual next load agrees.
        for (int step = 0; step < steps; step++)
        {
            if (countVisits) a.E(0x43); // inc ebx; the following cmp owns the branch flags
            a.E(0x39, 0x48, 8); // cmp [eax+8], ecx
            a.J(0x74, hit);
            a.E(0x8B, 0x10, 0x83, 0xC0, 0x80); // mov edx, [eax]; add eax, -128
            a.E(0x85, 0xD2);
            a.J(0x74, miss);
            a.E(0x39, 0xC2);
            a.J(0x75, "nonStride");
        }
        // Only hint after a full block of verified links. Traversal still follows actual links.
        if (prefetch != 0)
        {
            a.E(0x0F, 0x18, 0x88);
            a.D(unchecked((uint)(-128 * prefetch)));
        }
        a.J(0xEB, "walk");
        a.L("nonStride");
        a.E(0x8B, 0xC2);
        a.J(0xEB, "walk");
    }

    static uint InstallGridQueryFast(byte[] file, bool paired, IntPtr capture = default(IntPtr), bool quad = false)
    {
        var image = MapImage(file);
        var query = image.Skip((int)(GridQueryEntry - ImageBase)).Take(GridQueryLength).ToArray();
        if (query.Length != GridQueryLength ||
            !query.SequenceEqual(Read(IntPtr.Zero, GridQueryEntry, GridQueryLength)) ||
            !Read(IntPtr.Zero, 0x6DD8B0, 7).SequenceEqual(new byte[] {0x8B,0x81,0x54,0x04,0,0,0xC3}))
            throw new InvalidOperationException("Live grid query differs from the verified build.");
        if (capture != IntPtr.Zero)
        {
            if (!paired) throw new InvalidOperationException("Call capture requires the paired query.");
            var frames = new[] { Tuple.Create(0x693000u, 0x220), Tuple.Create(0x694AA0u, 0x12A),
                                 Tuple.Create(0x6EF7A0u, 0xF5) };
            foreach (var frame in frames)
                if (!image.Skip((int)(frame.Item1 - ImageBase)).Take(frame.Item2)
                          .SequenceEqual(Read(IntPtr.Zero, frame.Item1, frame.Item2)))
                    throw new InvalidOperationException("Live grid caller differs from the verified build.");
        }

        var code = Alloc(IntPtr.Zero, 4096);
        if (code == IntPtr.Zero) throw new InvalidOperationException("Could not allocate grid query code.");
        uint va = unchecked((uint)code.ToInt32());
        uint site = paired ? GridQueryEntry : GridQueryLookup;
        byte[] body = quad ? BuildGridQueryQuad(query, va, 0xCE3E30, 0x6DD8B0) :
                      paired ? BuildGridQueryPair(query, va, 0xCE3E30, 0x6DD8B0) :
                               BuildGridQueryFast(va, GridQueryNextCell, GridQueryExit);
        Write(IntPtr.Zero, va, body);
        uint entry = quad ? va + 0x700 : va;
        if (capture != IntPtr.Zero)
        {
            entry = va + 0x700;
            Write(IntPtr.Zero, entry, BuildGridCallProbe(entry, va, unchecked((uint)capture.ToInt32())));
        }
        var jump = new Asm(site);
        jump.Rel(0xE9, entry);
        jump.E(0x90,0x90);
        if (paired) jump.E(0x90);
        FlushCode(IntPtr.Zero);
        Write(IntPtr.Zero, site, jump.Done(paired ? 8 : 7));
        FlushCode(IntPtr.Zero);
        return va;
    }

    static byte[] BuildGridCallProbe(uint code, uint resume, uint state)
    {
        var a = new Asm(code);
        a.E(0x9C, 0x83, 0x3D); a.D(state); a.E(0);
        a.J(0x74, "unarmed");
        a.E(0x60, 0x8D, 0x6C, 0x24, 36); // pushad; ebp = original esp
        // Only inspect deep stack slots on the verified wrapper chain.
        a.E(0x81, 0x7D, 0); a.D(0x693216);
        a.J(0x75, "restore");
        a.E(0x81, 0x7D, 0x50); a.D(0x694BB1);
        a.J(0x75, "restore");
        a.E(0x83, 0x7D, 0x0C, 4);
        a.J(0x75, "restore");
        a.E(0x81, 0x3D); a.D(state + 4); a.D(GridCallCapacity);
        a.J(0x73, "restore");
        a.E(0xF0, 0xFF, 0x05); a.D(state + 8);
        a.E(0x83, 0x3D); a.D(state); a.E(0);
        a.J(0x74, "release");
        a.E(0xB8); a.D(1);
        a.E(0xF0, 0x0F, 0xC1, 0x05); a.D(state + 4);
        a.E(0x3D); a.D(GridCallCapacity);
        a.J(0x73, "release");
        a.E(0xC1, 0xE0, 6, 0x05); a.D(state + GridCallHeader);
        a.E(0x8B, 0x95); a.D(0x94); a.E(0x89, 0x10); // membership caller
        a.E(0x8B, 0x95); a.D(0xA8); a.E(0x89, 0x50, 4); // comparison caller
        a.E(0x8B, 0x4D, 0x14, 0x8B, 0x11, 0x89, 0x50, 8,
            0x8B, 0x51, 4, 0x89, 0x50, 12, 0x8B, 0x55, 0x10, 0x89, 0x50, 16);
        for (byte axis = 0; axis < 2; axis++)
        {
            a.E(0x8B, 0x4D, (byte)(4 + 4 * axis));
            for (byte i = 0; i < 4; i++)
                a.E(0x8B, 0x51, (byte)(4 * i), 0x89, 0x50, (byte)(20 + 16 * axis + 4 * i));
        }
        a.L("release");
        a.E(0xF0, 0xFF, 0x0D); a.D(state + 8);
        a.L("restore");
        a.E(0x61);
        a.L("unarmed");
        a.E(0x9D);
        a.Rel(0xE9, resume);
        return a.Done(0x200);
    }

    static string GridAuditPhase(double seconds)
    {
        if (seconds < 15) return "settle";
        if (seconds < 30) return "before";
        if (seconds < 50) return "audit";
        if (seconds < 65) return "after";
        return "done";
    }

    static bool ExportGridWriterStats(IntPtr data, TextWriter output, long end, GridWriterSite[] writers,
        int attempts = 1)
    {
        int stride = GridAuditSiteBytes / 4;
        var snapshot = new int[stride * writers.Length];
        // A consistent tally needs a quiet interval, without making the game thread wait.
        for (int attempt = 0; ; attempt++)
        {
            int generation = Marshal.ReadInt32(data, 20);
            if (Marshal.ReadInt32(data, 16) == 0)
            {
                Thread.MemoryBarrier();
                Marshal.Copy(IntPtr.Add(data, GridAuditWrites), snapshot, 0, snapshot.Length);
                Thread.MemoryBarrier();
                if (Marshal.ReadInt32(data, 16) == 0 && Marshal.ReadInt32(data, 20) == generation) break;
            }
            if (attempt + 1 == attempts) return false;
            Thread.Sleep(1);
        }
        for (int site = 0; site < writers.Length; site++)
        {
            int offset = site * stride;
            int total = snapshot[offset], overflow = snapshot[offset + 1];
            output.WriteLine("{0},{1},0,0,{2},{3}", end, writers[site].Address, total, overflow);
            for (int j = 0; j < GridAuditThreadSlots; j++)
            {
                int tid = snapshot[offset + 2 + 2 * j];
                if (tid != 0)
                    output.WriteLine("{0},{1},{2},{3},{4},{5}", end, writers[site].Address, tid,
                        snapshot[offset + 3 + 2 * j], total, overflow);
            }
        }
        output.Flush();
        return true;
    }

    static unsafe void CollectGridCalls(IntPtr data, string basename, bool heads, GridWriterSite[] writers,
        bool continuousWriters = false)
    {
        bool audit = writers.Length != 0;
        var armed = (int*)data.ToPointer();
        var record = new int[audit ? GridAuditFields : heads ? GridHeadFields : 13];
        int stride = audit ? GridAuditRecord : heads ? GridHeadRecord : GridCallRecord;
        var headValues = heads ? new int[GridHeadLimit] : null;
        using (var output = new StreamWriter(basename + (heads ? ".gridheads.csv" : ".gridcalls.csv")))
        using (var windows = audit ? new StreamWriter(basename + ".windows.csv") : null)
        using (var writes = audit ? new StreamWriter(basename + ".writes.csv") : null)
        {
            output.Write("qpc_start,qpc_end,frame_start,frame_end,member_site,compare_site,entity,member,layer,x0,x1,x2,x3,y0,y1,y2,y3");
            if (heads) output.Write(",comparison_id,object_layer,layer_reads,layer_mixed,found_before,found_after,head_count");
            if (audit)
            {
                output.Write(",query_tid,nodes,hit_head,hit_depth,hit_total,writes_before,writes_after,live_writers_before,live_writers_after,reverse_id,shadow_mask");
                windows.WriteLine("phase,qpc_start,qpc_end,logic_instance,frame_start,frame_end,query_rows");
                writes.WriteLine("qpc_end,site,tid,count,site_total,overflow");
                windows.Flush();
                writes.Flush();
            }
            output.WriteLine(heads ? ",heads" : "");
            output.Flush();
            var stop = basename + ".stop";
            var word = new byte[4];
            var process = GetCurrentProcess();
            long auditStart = 0;
            for (int batch = 0; batch < LogicCapacity / 5 && !File.Exists(stop); batch++)
            {
                LogicProbeSample first, last;
                bool haveFirst = TryReadLogicProbeSample(process, word, out first);
                string phase = !audit ? "capture" : auditStart == 0 || !haveFirst ? "wait" :
                    GridAuditPhase((double)(first.Qpc - auditStart) / Stopwatch.Frequency);
                if (phase == "done")
                {
                    if (continuousWriters)
                        ExportGridWriterStats(data, writes, first.Qpc, writers, attempts: 8);
                    windows.WriteLine("done,{0},{0},{1},{2},{2},0", first.Qpc, first.Instance, first.Frame);
                    break;
                }
                bool collect = haveFirst && first.Frame > 0 && (!audit || phase == "audit");
                try
                {
                    if (collect) Interlocked.Exchange(ref *armed, 1);
                    Thread.Sleep(500);
                }
                finally { Interlocked.Exchange(ref *armed, 0); }
                while (Marshal.ReadInt32(data, 8) != 0 ||
                    (audit && !continuousWriters && Marshal.ReadInt32(data, 16) != 0)) Thread.Sleep(1);
                int count = Math.Min(GridCallCapacity, Marshal.ReadInt32(data, 4));
                if (haveFirst && TryReadLogicProbeSample(process, word, out last) &&
                    first.Instance == last.Instance && first.Frame <= last.Frame)
                {
                    if (audit)
                    {
                        uint advanced = last.Frame - first.Frame;
                        if (auditStart == 0 && first.Frame > 0 && advanced > 0 && advanced <= 32)
                            auditStart = first.Qpc;
                        windows.WriteLine("{0},{1},{2},{3},{4},{5},{6}", phase, first.Qpc,
                            last.Qpc, first.Instance, first.Frame, last.Frame, count);
                        windows.Flush();
                        if (collect || continuousWriters)
                            ExportGridWriterStats(data, writes, last.Qpc, writers, attempts: continuousWriters ? 8 : 1);
                    }
                    for (int i = 0; i < count; i++)
                    {
                        var row = IntPtr.Add(data, GridCallHeader + i * stride);
                        Marshal.Copy(row, record, 0, record.Length);
                        output.Write("{0},{1},{2},{3},{4}", first.Qpc, last.Qpc, first.Frame, last.Frame,
                            string.Join(",", record));
                        if (heads)
                        {
                            int stored = Math.Min(GridHeadLimit, record[19]);
                            Marshal.Copy(IntPtr.Add(row, 4 * record.Length), headValues, 0, stored);
                            output.Write(',');
                            output.Write(string.Join(";", headValues.Take(stored)));
                        }
                        output.WriteLine();
                    }
                    output.Flush();
                }
                Marshal.WriteInt32(data, 4, 0);
            }
        }
    }

    static byte[] BuildGridQueryFast(uint code, uint nextCell, uint exit)
    {
        var a = new Asm(code);
        a.E(0x8B,0x54,0x24,0x5C,0x8B,0x4A,0x04);
        a.L("node");
        a.E(0x39,0x48,0x08);
        a.J(0x74, "found");
        a.E(0x8B,0x00,0x85,0xC0);
        a.J(0x75, "node");
        a.Rel(0xE9, nextCell);
        a.L("found");
        // The remaining cells cannot clear the result or write anything else.
        a.E(0xC6,0x42,0x08,0x01);
        a.Rel(0xE9, exit);
        return a.Done(128);
    }

    static byte[] BuildGridQueryPair(byte[] original, uint code, uint global, uint getter)
    {
        // The clone contains one external relative call. All rasterizer branches stay internal.
        byte[] result = new byte[0x6B0];
        original.CopyTo(result, 0);
        BitConverter.GetBytes(global).CopyTo(result, (int)(0x68EC42 - GridQueryEntry));

        Action<uint, uint, int, byte> redirect = (site, target, length, opcode) => {
            uint offset = site - GridQueryEntry;
            var patch = new Asm(code + offset);
            patch.Rel(opcode, target);
            while (patch.B.Count < length) patch.E(0x90);
            patch.Done(length).CopyTo(result, (int)offset);
        };
        redirect(GridQueryGetterCall, getter, 5, 0xE8);
        redirect(GridQueryEntry, code + 0x500, 8, 0xE9);
        redirect(GridQueryLookup, code + 0x540, 7, 0xE9);
        redirect(GridQueryExit, code + 0x650, 9, 0xE9);

        var init = new Asm(code + 0x500);
        init.E(original.Take(8).ToArray());
        init.E(0xC7,0x44,0x24,0x34,0,0,0,0); // pending list, private to this call
        init.Rel(0xE9, code + 8);
        init.Done(0x40).CopyTo(result, 0x500);
        BitConverter.GetBytes(global).CopyTo(result, 0x504);

        var a = new Asm(code + 0x540);
        // Keep one pending head until the next eligible cell. The epilogue drains odd batches.
        a.E(0x8B,0x54,0x24,0x44,0x85,0xD2);
        a.J(0x75, "pair");
        a.E(0x89,0x44,0x24,0x44,0x33,0xC0);
        a.Rel(0xE9, code + GridQueryNextCell - GridQueryEntry);
        a.L("pair");
        a.E(0xC7,0x44,0x24,0x44,0,0,0,0,0x8B,0x4C,0x24,0x5C,0x8B,0x49,0x04);
        a.L("both");
        a.E(0x39,0x48,0x08);
        a.J(0x74, "hit");
        a.E(0x8B,0x00,0x39,0x4A,0x08);
        a.J(0x74, "hit");
        a.E(0x8B,0x12,0x85,0xC0);
        a.J(0x74, "useEdx");
        a.E(0x85,0xD2);
        a.J(0x75, "both");
        a.J(0xEB, "one");
        a.L("useEdx");
        a.E(0x8B,0xC2,0x85,0xC0);
        a.J(0x74, "miss");
        a.L("one");
        a.E(0x39,0x48,0x08);
        a.J(0x74, "hit");
        a.E(0x8B,0x00,0x85,0xC0);
        a.J(0x75, "one");
        a.L("miss");
        a.Rel(0xE9, code + GridQueryNextCell - GridQueryEntry);
        a.L("hit");
        a.Rel(0xE9, code + 0x690);
        a.Done(0x110).CopyTo(result, 0x540);

        var tail = new Asm(code + 0x650);
        tail.E(0x8B,0x44,0x24,0x44,0x85,0xC0);
        tail.J(0x74, "done");
        tail.E(0x8B,0x54,0x24,0x5C,0x8B,0x4A,0x04);
        tail.L("last");
        tail.E(0x39,0x48,0x08);
        tail.J(0x74, "found");
        tail.E(0x8B,0x00,0x85,0xC0);
        tail.J(0x75, "last");
        tail.L("done");
        tail.Rel(0xE9, code + 0x698);
        tail.L("found");
        tail.Rel(0xE9, code + 0x690);
        tail.Done(0x40).CopyTo(result, 0x650);
        new byte[] {0x8B,0x54,0x24,0x5C,0xC6,0x42,0x08,0x01}.CopyTo(result, 0x690);
        Array.Copy(original, (int)(GridQueryExit - GridQueryEntry), result, 0x698, 10);
        return result;
    }

    static byte[] BuildGridQueryQuad(byte[] original, uint code, uint global, uint getter)
    {
        const uint lookup = 0x800, tail = 0x880, walk = 0x8A0;
        byte[] result = new byte[0xD00];
        BuildGridQueryPair(original, code, global, getter).CopyTo(result, 0);
        Action<uint, uint> jump = (offset, target) => {
            var stub = new Asm(code + offset);
            stub.Rel(0xE9, code + target);
            stub.Done(5).CopyTo(result, offset);
        };
        jump(0x540, lookup);
        jump(0x650, tail);

        var wrapper = new Asm(code + 0x700);
        // The cloned query sees the original five arguments followed by three private heads.
        wrapper.E(0x6A,0,0x6A,0,0x6A,0);
        for (int i = 0; i < 5; i++) wrapper.E(0xFF,0x74,0x24,0x20);
        wrapper.Rel(0xE8, code);
        wrapper.E(0x83,0xC4,0x20,0xC3);
        wrapper.Done(0x100).CopyTo(result, 0x700);

        var collect = new Asm(code + lookup);
        for (byte slot = 0; slot < 3; slot++)
        {
            byte offset = (byte)(0x60 + slot * 4);
            collect.E(0x83,0x7C,0x24,offset,0);
            collect.J(0x75, "occupied" + slot);
            collect.E(0x89,0x44,0x24,offset,0x33,0xC0);
            collect.Rel(0xE9, code + GridQueryNextCell - GridQueryEntry);
            collect.L("occupied" + slot);
        }
        collect.Rel(0xE9, code + walk);
        collect.Done((int)(tail - lookup)).CopyTo(result, lookup);

        var remaining = new Asm(code + tail);
        remaining.E(0xC7,0x44,0x24,0x44,1,0,0,0,0x33,0xC0);
        remaining.Rel(0xE9, code + walk);
        remaining.Done((int)(walk - tail)).CopyTo(result, tail);

        var a = new Asm(code + walk);
        a.E(0x56,0x57,0x8B,0x54,0x24,0x68,0x8B,0x74,0x24,0x6C,0x8B,0x7C,0x24,0x70);
        a.E(0x33,0xC9,0x89,0x4C,0x24,0x68,0x89,0x4C,0x24,0x6C,0x89,0x4C,0x24,0x70);
        a.E(0x8B,0x4C,0x24,0x64,0x8B,0x49,0x04);
        byte[] regs = {0, 2, 6, 7}; // eax, edx, esi, edi
        for (int n = 4; n >= 1; n--)
        {
            a.L("check" + n);
            for (int i = 0; i < n; i++)
            {
                byte reg = regs[i];
                a.E(0x85, (byte)(0xC0 | (reg << 3) | reg));
                a.J(0x74, "drop" + n + "_" + i);
            }
            for (int i = 0; i < n; i++)
            {
                byte reg = regs[i];
                a.E(0x39, (byte)(0x48 | reg), 0x08);
                a.J(0x74, "hit");
                a.E(0x8B, (byte)((reg << 3) | reg));
            }
            a.J(0xEB, "check" + n);
            for (int i = 0; i < n; i++)
            {
                a.L("drop" + n + "_" + i);
                if (i != n - 1) a.E(0x8B, (byte)(0xC0 | (regs[i] << 3) | regs[n - 1]));
                if (i == n - 1 && n > 1) continue;
                a.J(0xEB, n == 1 ? "miss" : "check" + (n - 1));
            }
        }
        a.L("miss");
        a.E(0x5F,0x5E,0x83,0x7C,0x24,0x44,0);
        a.J(0x75, "done");
        a.Rel(0xE9, code + GridQueryNextCell - GridQueryEntry);
        a.L("done");
        a.Rel(0xE9, code + 0x698);
        a.L("hit");
        a.E(0x5F,0x5E);
        a.Rel(0xE9, code + 0x690);
        a.Done(result.Length - (int)walk).CopyTo(result, walk);
        return result;
    }
}
