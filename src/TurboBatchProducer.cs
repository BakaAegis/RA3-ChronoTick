using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

static partial class Program
{
    const int TurboBatchDefaultWorkers = 4;
    const int TurboBatchMaxHeads = 256;
    const uint TurboBatchDescriptorSite = 0x68ECEE;

    static bool ParseTurboBatchWorkers(string setting, out int workers)
    {
        workers = TurboBatchDefaultWorkers;
        if (string.IsNullOrWhiteSpace(setting)) return true;
        return int.TryParse(setting, NumberStyles.None, CultureInfo.InvariantCulture, out workers) &&
            workers >= 1 && workers <= 8;
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    delegate int TurboBatchPolygon(IntPtr x, IntPtr y, int count, int layer, IntPtr request);

    // Copy only the selector; the replacement never enters a membership walk.
    static byte[] BuildTurboBatchPolygon(byte[] image, uint code, uint gridGlobal, uint getter, uint output,
        uint query = GridQueryEntry, uint imageGrid = 0xCE3E30, uint imageGetter = GridQueryLayerGetter)
    {
        int hook = (int)(TurboBatchDescriptorSite - GridQueryEntry);
        byte[] original = ReleaseSlice(image, query, GridQueryLength);
        if (!original.Skip(hook).Take(7).SequenceEqual(ReleaseHex("8B400C85C0741C")))
            throw new InvalidDataException("Turbo polygon descriptor landing differs.");
        var body = new byte[0x580];
        original.CopyTo(body, 0);
        foreach (uint site in new[] { 0x68E964u, 0x68EC42u })
        {
            int at = (int)(site - GridQueryEntry);
            if (BitConverter.ToUInt32(body, at) != imageGrid)
                throw new InvalidDataException("Turbo polygon grid root differs.");
            BitConverter.GetBytes(gridGlobal).CopyTo(body, at);
        }
        const uint tap = 0x500;
        ReleaseRel(code + (uint)hook, code + tap, 0xE9, 7).CopyTo(body, hook);
        uint call = GridQueryGetterCall - GridQueryEntry;
        if (original[call] != 0xE8 ||
            unchecked(query + call + 5u + BitConverter.ToUInt32(original, (int)call + 1)) != imageGetter)
            throw new InvalidDataException("Turbo polygon layer getter differs.");
        ReleaseRel(code + call, getter, 0xE8, 5).CopyTo(body, call);

        var a = new Asm(code + tap);
        a.E(0x9C, 0x50, 0x51, 0x8B, 0x40, 0x0C, 0x85, 0xC0); // pushfd; push eax/ecx; head = descriptor->head
        a.J(0x74, "next");
        a.E(0x8B, 0x0D); a.D(output);
        a.E(0x81, 0xF9); a.D(TurboBatchMaxHeads);
        a.J(0x77, "next");
        a.E(0xFF, 0x05); a.D(output);
        a.E(0x81, 0xF9); a.D(TurboBatchMaxHeads);
        a.J(0x73, "next");
        a.E(0x89, 0x04, 0x8D); a.D(output + 4); // private heads[count]
        a.L("next");
        a.E(0x59, 0x58, 0x9D);
        a.Rel(0xE9, code + GridQueryNextCell - GridQueryEntry);
        a.Done(body.Length - (int)tap).CopyTo(body, tap);
        return body;
    }

#if RA3_V02_TURBO
    sealed class TurboImage
    {
        public readonly uint Query, Grid, Getter, Radius, RadiusConstant, PolygonCaller, PolygonSetup,
            CollisionRoot, EndpointVtable, PairDelta, PairConstant;

        TurboImage(uint query, uint grid, uint getter, uint radius, uint radiusConstant,
            uint polygonCaller, uint polygonSetup, uint root, uint vtable, uint pairDelta, uint pairConstant)
        {
            Query = query; Grid = grid; Getter = getter; Radius = radius; RadiusConstant = radiusConstant;
            PolygonCaller = polygonCaller; PolygonSetup = polygonSetup; CollisionRoot = root;
            EndpointVtable = vtable; PairDelta = pairDelta; PairConstant = pairConstant;
        }

        public uint Pair(uint trainerAddress) { return trainerAddress + PairDelta; }
        public static readonly TurboImage Trainer = new TurboImage(GridQueryEntry, 0xCE3E30, GridQueryLayerGetter,
            0x688230, 0xBE8B30, 0x694BAC, 0x693000, 0xCE2FA4, 0xC4DAF4, 0, 0xBE91A8);
        public static readonly TurboImage Steam = new TurboImage(0x6CD3B0, SteamGridGlobal, SteamGridGetter,
            0x6C6C00, 0xBE8A98, 0x6D353C, 0x6D19D0, 0xCE8134, 0xC54B44, 0x191290, 0xBE8CB0);
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int TurboCopySnapshot(IntPtr destination, IntPtr source, uint length);

    [StructLayout(LayoutKind.Sequential)]
    struct TurboMemoryRegion
    {
        public uint Base, AllocationBase, AllocationProtect, Size, State, Protect, Type;
    }

    [DllImport("kernel32.dll", EntryPoint = "VirtualQuery", ExactSpelling = true)]
    static extern UIntPtr TurboQueryMemory(IntPtr address, out TurboMemoryRegion info, UIntPtr size);

    sealed class TurboSnapshotReader
    {
        readonly TurboCopySnapshot copy;
        readonly TurboMemoryRegion[] regions = new TurboMemoryRegion[64];

        public TurboSnapshotReader(TurboCopySnapshot copy) { this.copy = copy; }

        public void Begin() { Array.Clear(regions, 0, regions.Length); }

        static bool Contains(TurboMemoryRegion r, uint address, uint length)
        {
            return r.Size >= length && address >= r.Base && address - r.Base <= r.Size - length;
        }

        unsafe public bool Read(uint address, byte[] buffer)
        {
            uint length = (uint)buffer.Length;
            if (address < 0x10000 || address > uint.MaxValue - length) return false;
            int slot = (int)(address >> 12) & (regions.Length - 1);
            var info = regions[slot];
            if (!Contains(info, address, length))
            {
                var size = (UIntPtr)28;
                if (TurboQueryMemory(Ra3Address(address), out info, size) != size ||
                    info.State != MEM_COMMIT || (info.Protect & 0x100) != 0)
                    return false;
                switch (info.Protect & 0xff)
                {
                    case 2: case 4: case 8: case 0x20: case 0x40: case 0x80: break;
                    default: return false;
                }
                // Region-spanning reads use the original OS check, including the second region.
                if (!Contains(info, address, length))
                {
                    UIntPtr read;
                    return ReadProcessMemory(GetCurrentProcess(), Ra3Address(address), buffer,
                        (UIntPtr)length, out read) && read.ToUInt32() == length;
                }
                regions[slot] = info;
            }
            fixed (byte* destination = buffer)
            {
                if (copy(new IntPtr(destination), Ra3Address(address), length) != 0) return true;
            }
            regions[slot] = new TurboMemoryRegion();
            return false;
        }
    }

    // This mode publishes only exact rows for the current dispatch. The engine
    // still applies its original AI admission, range, and terrain checks.
    sealed class TurboBatchPhase
    {
        public const int TableSlots = 8192, RowWords = 128;
        public const int EntryShift = 6;
        const int MaxTargets = RowWords * 32, MaxRows = 1024, MaxRegistryRecords = 8192;
        public const uint PolygonCaller = 0x694BAC, PolygonSetup = 0x693000;
        public const uint Dispatch = 0x9980E0;
        const uint CollisionRoot = 0xCE2FA4, GridGlobal = 0xCE3E30;
        public const int Ready = 0, Epoch = 4, Hits = 8, Probes = 12, Fused = 16,
            Lifetime = 20, CapturedLifetime = 24, Tables = 64;
        public static readonly GridWriterSite[] Lifetimes = {
            ReleaseSite(0x997B90, "568B742408"),
            ReleaseSite(0x998550, "55578B7C240C"),
            ReleaseSite(0x997DD0, "8B01834004FF")
        };
        const int HeadArea = Tables + (TableSlots << EntryShift);
        const int BitArea = HeadArea + 4096;
        const int TotalBytes = BitArea + MaxRows * RowWords * 4;
        const int MaxHeadsPerPhase = 8192, MaxNodesPerPhase = 96 * 1024;
        const string KillFile = "RA3TurboBatch.kill";

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate void BeforeDispatch(int kind, uint manager, uint unused, uint unused2);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        delegate int Radius(IntPtr obj);

        struct Source
        {
            public uint Obj;
            public int Slot;
        }

        struct Span
        {
            public int Start, Count;
        }

        readonly IntPtr process = GetCurrentProcess();
        readonly byte[] word = new byte[4], node = new byte[12];
        readonly byte[] endpointBytes = new byte[0x14], interfaceBytes = new byte[0x6C],
            objectBytes = new byte[0x458], occupancyBytes = new byte[0x14];
        readonly int[] table = new int[TableSlots << (EntryShift - 2)];
        readonly int[] bits = new int[MaxRows * RowWords];
        readonly Source[] sources = new Source[MaxTargets];
        readonly int[][][] work = new int[MaxRows][][];
        readonly int[] headWords = new int[TurboBatchMaxHeads];
        readonly Dictionary<uint, int[]> chains = new Dictionary<uint, int[]>();
        readonly TurboSnapshotReader direct;
        readonly Dictionary<uint, Span> chainSpans;
        readonly int[] flatMembers;
        readonly Span[] flatHeads, flatRows;
        readonly Dictionary<uint, int> index = new Dictionary<uint, int>();
        readonly HashSet<uint> visited = new HashSet<uint>();
        readonly List<int> members = new List<int>();
        readonly int[] xs = new int[4], ys = new int[4];
        readonly ParallelOptions options;
        readonly TurboBatchPolygon polygon;
        readonly Radius radius;
        readonly BeforeDispatch callback;
        readonly Action<string> log;
        readonly uint scope, memo, collisionRoot, gridGlobal, endpointVtable;
        readonly string killFile;
        int chainNodes, flatMemberCount, failures, ticks, startHits, startProbes, startTicks;
        int registryPeak, targetPeak, rowPeak;
        int guarded, gridUnavailable, registryRejected, fewTargets, noRows, budgetLimited, stale;
        readonly int[] startRejections = new int[8];
        long preparation, startPreparation;
        bool reported, manuallyStopped;
        public readonly uint Address, Callback, ThreadId;

        public TurboBatchPhase(byte[] image, uint selector, uint scope, uint memo, string dir, int workers,
            Action<string> log, Action<uint, byte[]> emit, TurboCopySnapshot copy = null)
            : this(image, selector, scope, memo, dir, workers, log, emit, TurboImage.Trainer, copy)
        { }

        public TurboBatchPhase(byte[] image, uint selector, uint scope, uint memo, string dir, int workers,
            Action<string> log, Action<uint, byte[]> emit, TurboImage layout, TurboCopySnapshot copy = null)
            : this(image, selector, scope, memo, dir, workers, log, emit, layout.CollisionRoot, layout.Grid,
                layout.Getter, layout.Radius, copy, layout)
        { }

        public TurboBatchPhase(byte[] image, uint selector, uint scope, uint memo, string dir, int workers,
            Action<string> log, Action<uint, byte[]> emit, uint collisionRoot, uint gridGlobal,
            uint getter, uint radiusAddress, TurboCopySnapshot copy = null, TurboImage layout = null)
        {
            layout = layout ?? TurboImage.Trainer;
            this.scope = scope;
            this.memo = memo;
            this.log = log;
            this.collisionRoot = collisionRoot;
            this.gridGlobal = gridGlobal;
            endpointVtable = layout.EndpointVtable;
            if (copy != null)
            {
                direct = new TurboSnapshotReader(copy);
                chainSpans = new Dictionary<uint, Span>(MaxHeadsPerPhase);
                flatMembers = new int[MaxNodesPerPhase];
                flatHeads = new Span[MaxHeadsPerPhase];
                flatRows = new Span[MaxRows];
            }
            options = new ParallelOptions { MaxDegreeOfParallelism = workers };
            killFile = Path.Combine(dir, KillFile);
            if (File.Exists(killFile)) throw new InvalidOperationException("Turbo Batch Kill Switch present.");
            var state = VirtualAlloc(IntPtr.Zero, (UIntPtr)TotalBytes, MEM_COMMIT | MEM_RESERVE, 4);
            if (state == IntPtr.Zero) throw new InvalidOperationException("Turbo Batch state allocation failed.");
            Address = ReleaseVa(state);
            ThreadId = GetCurrentThreadId();
            emit(selector, BuildTurboBatchPolygon(image, selector, gridGlobal, getter, Address + HeadArea,
                layout.Query, layout.Grid, layout.Getter));
            polygon = (TurboBatchPolygon)Marshal.GetDelegateForFunctionPointer(Ra3Address(selector), typeof(TurboBatchPolygon));
            radius = (Radius)Marshal.GetDelegateForFunctionPointer(Ra3Address(radiusAddress), typeof(Radius));
            callback = Capture;
            Callback = ReleaseVa(Marshal.GetFunctionPointerForDelegate(callback));
        }

        static int Slot(uint obj) { return (int)(obj >> 4) & (TableSlots - 1); }
        public void InvalidateWorldRows() { Marshal.WriteInt32(Ra3Address(Address), Ready, 0); }
        bool Word(uint address, out uint value)
        {
            if (direct != null)
            {
                bool ok = direct.Read(address, word);
                value = ok ? BitConverter.ToUInt32(word, 0) : 0;
                return ok;
            }
            value = 0;
            return address >= 0x10000 && address <= uint.MaxValue - 4 &&
                ReadProbeWord(process, address, word, out value);
        }

        bool Block(uint address, byte[] buffer)
        {
            if (direct != null) return direct.Read(address, buffer);
            UIntPtr count;
            return address >= 0x10000 && address <= uint.MaxValue - (uint)buffer.Length &&
                ReadProcessMemory(process, Ra3Address(address), buffer, (UIntPtr)buffer.Length, out count) &&
                count.ToUInt32() == buffer.Length;
        }

        bool Locate(uint manager, out int count, out int records)
        {
            uint collision, realManager, endpoint, previous = manager;
            count = records = 0;
            if (!Word(collisionRoot, out collision) || !Word(collision + 0x28, out realManager) ||
                realManager != manager || !Word(manager, out endpoint)) return false;
            visited.Clear();
            while (endpoint != 0)
            {
                if (records == MaxRegistryRecords || !visited.Add(endpoint) || !Block(endpoint, endpointBytes) ||
                    BitConverter.ToUInt32(endpointBytes, 0) != manager ||
                    BitConverter.ToUInt32(endpointBytes, 0x0C) != previous)
                    return false;
                ++records;
                uint iface = BitConverter.ToUInt32(endpointBytes, 4);
                if (count < MaxTargets && iface != 0 && Block(iface, interfaceBytes) &&
                    BitConverter.ToUInt32(interfaceBytes, 0) == endpointVtable)
                {
                    uint id = BitConverter.ToUInt32(interfaceBytes, 0x68);
                    if (iface < 0x10074) return false;
                    uint obj = iface - 0x74;
                    int slot = Slot(obj) << (EntryShift - 2);
                    if (table[slot] == 0 && id != 0)
                    {
                        table[slot] = (int)obj;
                        table[slot + 1] = (int)id;
                        table[slot + 2] = count;
                        sources[count] = new Source { Obj = obj, Slot = slot };
                        index.Add(obj, count++);
                    }
                }
                previous = endpoint + 0x10;
                endpoint = BitConverter.ToUInt32(endpointBytes, 0x10);
            }
            return true;
        }

        enum Frozen { Unsupported, Row, Budget, Invalid }

        Frozen FreezeChain(uint head, out int[] frozen)
        {
            if (chains.TryGetValue(head, out frozen)) return Frozen.Row;
            visited.Clear();
            members.Clear();
            for (uint at = head; at != 0;)
            {
                if (chainNodes == MaxNodesPerPhase) return Frozen.Budget;
                if ((at & 3) != 0 || !visited.Add(at) || !Block(at, node)) return Frozen.Invalid;
                ++chainNodes;
                int target;
                if (index.TryGetValue(BitConverter.ToUInt32(node, 8), out target)) members.Add(target);
                at = BitConverter.ToUInt32(node, 0);
            }
            frozen = members.ToArray();
            chains.Add(head, frozen);
            return Frozen.Row;
        }

        Frozen FreezeChain(uint head, out Span frozen)
        {
            if (chainSpans.TryGetValue(head, out frozen)) return Frozen.Row;
            visited.Clear();
            int start = flatMemberCount;
            for (uint at = head; at != 0;)
            {
                if (chainNodes == MaxNodesPerPhase) return Frozen.Budget;
                if ((at & 3) != 0 || !visited.Add(at) || !Block(at, node)) return Frozen.Invalid;
                ++chainNodes;
                int target;
                if (index.TryGetValue(BitConverter.ToUInt32(node, 8), out target))
                    flatMembers[flatMemberCount++] = target;
                at = BitConverter.ToUInt32(node, 0);
            }
            frozen = new Span { Start = start, Count = flatMemberCount - start };
            chainSpans.Add(head, frozen);
            return Frozen.Row;
        }

        Frozen FreezeSource(Source source, int row, ref int phaseHeads)
        {
            uint geometry, radiusBits;
            if (!Block(source.Obj, objectBytes)) return Frozen.Unsupported;
            uint occ = BitConverter.ToUInt32(objectBytes, 0x10C), type = BitConverter.ToUInt32(objectBytes, 4);
            if (!Block(occ, occupancyBytes) || BitConverter.ToUInt32(occupancyBytes, 0) != source.Obj ||
                type < 0x10000 ||
                !Word(type + 0x14, out geometry) || geometry == 0 ||
                !Word(geometry + 0x110, out radiusBits))
                return Frozen.Unsupported; // Still available as a target.
            int x = BitConverter.ToInt32(occupancyBytes, 4), y = BitConverter.ToInt32(occupancyBytes, 8);
            uint angle = BitConverter.ToUInt32(occupancyBytes, 12), layer = BitConverter.ToUInt32(occupancyBytes, 16);
            int effective = BitConverter.ToInt32(objectBytes, 0x454);
            if (x < -4096 || x > 4096 || y < -4096 || y > 4096) return Frozen.Unsupported;
            int width = radius(Ra3Address(source.Obj));
            if (width <= 1 || width > 16 || (width > 3 && angle != 0)) return Frozen.Unsupported;
            int x0 = x - width / 2, x1 = x0 + width - 1, y0 = y - width / 2, y1 = y0 + width - 1;
            xs[0] = xs[3] = x0; xs[1] = xs[2] = x1;
            ys[0] = ys[1] = y0; ys[2] = ys[3] = y1;
            IntPtr output = Ra3Address(Address + HeadArea);
            IntPtr request = IntPtr.Add(output, 2048);
            Marshal.WriteInt32(request, (int)source.Obj);
            Marshal.WriteInt32(output, 0);
            unsafe
            {
                fixed (int* xp = xs, yp = ys)
                    polygon((IntPtr)xp, (IntPtr)yp, 4, (int)layer, request);
            }
            int count = Marshal.ReadInt32(output);
            if (count < 0) return Frozen.Invalid;
            if (count > TurboBatchMaxHeads || phaseHeads > MaxHeadsPerPhase - count) return Frozen.Budget;
            if (count == 0) return Frozen.Unsupported;
            int firstHead = phaseHeads;
            phaseHeads += count;
            Marshal.Copy(IntPtr.Add(output, 4), headWords, 0, count);
            if (direct != null)
            {
                for (int h = 0; h < count; ++h)
                {
                    var result = FreezeChain((uint)headWords[h], out flatHeads[firstHead + h]);
                    if (result != Frozen.Row) return result;
                }
                flatRows[row] = new Span { Start = firstHead, Count = count };
            }
            else
            {
                var frozen = new int[count][];
                for (int h = 0; h < count; ++h)
                {
                    var result = FreezeChain((uint)headWords[h], out frozen[h]);
                    if (result != Frozen.Row) return result;
                }
                work[row] = frozen;
            }
            table[source.Slot + 3] = (int)(Address + BitArea + (uint)(row * RowWords * 4));
            table[source.Slot + 4] = x;
            table[source.Slot + 5] = y;
            table[source.Slot + 6] = width;
            table[source.Slot + 7] = (int)layer;
            table[source.Slot + 8] = effective;
            return Frozen.Row;
        }

        void BuildRow(int row, int[] output)
        {
            int start = row * RowWords;
            if (direct == null)
            {
                foreach (int[] list in work[row])
                    foreach (int target in list)
                        output[start + (target >> 5)] |= 1 << (target & 31);
                return;
            }
            Span heads = flatRows[row];
            for (int h = heads.Start, end = h + heads.Count; h < end; ++h)
            {
                Span chain = flatHeads[h];
                for (int i = chain.Start, last = i + chain.Count; i < last; ++i)
                {
                    int target = flatMembers[i];
                    output[start + (target >> 5)] |= 1 << (target & 31);
                }
            }
        }

        void Capture(int kind, uint manager, uint unused, uint unused2)
        {
            long begin = Stopwatch.GetTimestamp();
            IntPtr state = Ra3Address(Address);
            Marshal.WriteInt32(state, Ready, 0);
            try
            {
                if (Marshal.ReadInt32(state, Fused) != 0)
                {
                    if (!reported) log("Turbo Batch fused; native canary disagreed; discard this A/B run.");
                    reported = true;
                    return;
                }
                if (!manuallyStopped && File.Exists(killFile))
                {
                    manuallyStopped = true;
                    log("Turbo Batch stopped by Kill Switch; discard this A/B run.");
                }
                if (GetCurrentThreadId() != ThreadId || manuallyStopped || failures >= 3 ||
                    unchecked((uint)Marshal.ReadInt32(Ra3Address(scope + GridScopeOwner))) != ThreadId ||
                    Marshal.ReadByte(Ra3Address(memo + GridMemoScopeBlocked)) != 0 ||
                    Marshal.ReadInt32(Ra3Address(memo + GridMemoWriters)) != 0 ||
                    Marshal.ReadInt32(Ra3Address(memo + GridRepeatArmed)) != 1)
                { ++guarded; return; }
                int epoch = Marshal.ReadInt32(Ra3Address(scope + GridScopeWrites));
                int lifetime = Marshal.ReadInt32(state, Lifetime);
                if (direct != null) direct.Begin();
                uint root, grid, enabled;
                if (!Word(gridGlobal, out root) || !Word(root + 0x28, out grid) ||
                    !Word(grid + 8, out enabled) || (enabled & 255) == 0)
                { ++gridUnavailable; return; }
                Array.Clear(table, 0, table.Length);
                index.Clear();
                if (direct == null) chains.Clear();
                else chainSpans.Clear();
                chainNodes = flatMemberCount = 0;
                int count, records;
                bool located = Locate(manager, out count, out records);
                registryPeak = Math.Max(registryPeak, records);
                targetPeak = Math.Max(targetPeak, count);
                if (!located) { ++registryRejected; return; }
                if (count < 32) { ++fewTargets; return; }
                int phaseHeads = 0, rows = 0;
                for (int i = 0; i < count; ++i)
                {
                    if (rows == MaxRows) { ++budgetLimited; break; }
                    var result = FreezeSource(sources[i], rows, ref phaseHeads);
                    if (result == Frozen.Budget) { ++budgetLimited; break; }
                    if (result == Frozen.Invalid)
                        throw new InvalidDataException("Invalid occupancy chain.");
                    if (result == Frozen.Row) ++rows;
                }
                if (rows == 0) { ++noRows; return; }
                rowPeak = Math.Max(rowPeak, rows);
                Array.Clear(bits, 0, rows * RowWords);
                Parallel.For(0, rows, options, i => BuildRow(i, bits));
                if (ticks == 0)
                {
                    var expected = new int[rows * RowWords];
                    for (int i = 0; i < rows; ++i)
                        BuildRow(i, expected);
                    if (!expected.SequenceEqual(bits.Take(expected.Length)))
                        throw new InvalidDataException("Parallel startup self-check differs from serial.");
                }
                if (epoch != Marshal.ReadInt32(Ra3Address(scope + GridScopeWrites)) ||
                    lifetime != Marshal.ReadInt32(state, Lifetime) ||
                    Marshal.ReadByte(Ra3Address(memo + GridMemoScopeBlocked)) != 0 ||
                    Marshal.ReadInt32(Ra3Address(memo + GridMemoWriters)) != 0 ||
                    Marshal.ReadInt32(Ra3Address(memo + GridRepeatArmed)) != 1)
                { ++stale; return; }
                Marshal.Copy(bits, 0, Ra3Address(Address + BitArea), rows * RowWords);
                Marshal.Copy(table, 0, Ra3Address(Address + Tables), table.Length);
                Marshal.WriteInt32(state, Epoch, epoch);
                Marshal.WriteInt32(state, CapturedLifetime, lifetime);
                Marshal.WriteInt32(state, Ready, 1);
                if (Interlocked.Increment(ref ticks) == 1) log("Turbo Batch published frozen polygon rows; workers=" +
                    options.MaxDegreeOfParallelism + "; registry=" + records + "; targets=" + count +
                    "; rows=" + rows + "; heads=" + phaseHeads + ".");
                if (ticks % 256 == 0)
                    log("Turbo Batch 256 published dispatches; bypasses=" + Marshal.ReadInt32(state, Hits) + ".");
            }
            catch (Exception ex)
            {
                Marshal.WriteInt32(state, Ready, 0);
                if (++failures == 3) log("Turbo Batch disabled after snapshot errors: " + ex.GetType().Name + ".");
            }
            finally { Interlocked.Add(ref preparation, Stopwatch.GetTimestamp() - begin); }
        }

        public void StartEvidence()
        {
            IntPtr state = Ra3Address(Address);
            startHits = Marshal.ReadInt32(state, Hits);
            startProbes = Marshal.ReadInt32(state, Probes);
            startTicks = Interlocked.CompareExchange(ref ticks, 0, 0);
            startPreparation = Interlocked.Read(ref preparation);
            SnapshotRejections().CopyTo(startRejections, 0);
            registryPeak = targetPeak = rowPeak = 0;
        }

        public bool CleanWindow()
        {
            IntPtr state = Ra3Address(Address);
            return Marshal.ReadInt32(state, Fused) == 0 && Marshal.ReadInt32(state, Hits) != startHits &&
                Volatile.Read(ref ticks) > startTicks && !manuallyStopped && !File.Exists(killFile);
        }

#if RA3_TURBO_LAN || RA3_LAN_AUTO
        public string LiveStatus()
        {
            IntPtr state = Ra3Address(Address);
            return string.Format(CultureInfo.InvariantCulture,
                "workers={0}; published={1}; bypasses_mod32={2}; fuse={3}; capture_errors={4}; stopped={5}.",
                options.MaxDegreeOfParallelism, Volatile.Read(ref ticks),
                unchecked((uint)Marshal.ReadInt32(state, Hits)), Marshal.ReadInt32(state, Fused),
                Volatile.Read(ref failures), File.Exists(killFile) || manuallyStopped ? 1 : 0);
        }
#endif

        int[] SnapshotRejections()
        {
            return new[] { guarded, gridUnavailable, registryRejected, fewTargets, noRows,
                budgetLimited, stale, failures };
        }

        public string Evidence()
        {
            IntPtr state = Ra3Address(Address);
            return string.Format(CultureInfo.InvariantCulture,
                " workers={0}; bypasses={1}; admitted={2}; published={3}; preparation_ms={4:F2}; fuse={5};" +
                " peak_registry/targets/rows={6}/{7}/{8}; guard/grid/registry/few/empty/budget/stale/error={9}.",
                options.MaxDegreeOfParallelism, unchecked(Marshal.ReadInt32(state, Hits) - startHits),
                unchecked(Marshal.ReadInt32(state, Probes) - startProbes),
                Interlocked.CompareExchange(ref ticks, 0, 0) - startTicks,
                (Interlocked.Read(ref preparation) - startPreparation) * 1000.0 / Stopwatch.Frequency,
                Marshal.ReadInt32(state, Fused), registryPeak, targetPeak, rowPeak,
                string.Join("/", SnapshotRejections().Select((n, i) =>
                    (n - startRejections[i]).ToString(CultureInfo.InvariantCulture)).ToArray()));
        }
    }

    static byte[] BuildTurboBatchDispatch(uint code, uint state, uint callback, uint target, uint authority = 0)
    {
        var a = new Asm(code);
        a.E(0x9C);
        if (authority != 0)
        {
            a.E(0x83, 0x3D); a.D(authority); a.E(1);
            a.J(0x75, "compat");
        }
        EmitTurboCallback(a, callback, 0, () => a.E(0x6A, 0, 0x6A, 0, 0x51));
        a.E(0x9D);
        a.Rel(0xE8, target);
        a.E(0xC7, 0x05); a.D(state + TurboBatchPhase.Ready); a.D(0);
        a.E(0xC3);
        if (authority != 0)
        {
            a.L("compat");
            a.E(0x9D);
            a.Rel(0xE9, target);
        }
        return a.Done(0x100);
    }

    static byte[] BuildTurboBatchInvalidate(uint code, uint state, GridWriterSite site)
    {
        var a = new Asm(code);
        a.E(0x9C, 0xF0, 0xFF, 0x05); a.D(state + TurboBatchPhase.Lifetime);
        a.E(0xC7, 0x05); a.D(state + TurboBatchPhase.Ready); a.D(0);
        a.E(0x9D);
        a.E(site.Bytes);
        a.Rel(0xE9, site.Address + (uint)site.Bytes.Length);
        return a.Done(0x40);
    }

    static byte[] BuildTurboBatchConsumer(uint code, uint state, uint scope, uint memo, uint stock,
        uint tid, uint sampleMask = 8191, uint authority = 0)
    {
        var a = new Asm(code);
        if (authority != 0)
        {
            a.E(0x83, 0x3D); a.D(authority); a.E(1);
            a.J(0x75, "stock");
        }
        a.E(0x83, 0x3D); a.D(state + TurboBatchPhase.Ready); a.E(1);
        a.J(0x75, "stock");
        a.E(0x64, 0xA1); a.D(0x24);
        a.E(0x3D); a.D(tid);
        a.J(0x75, "stock");
        a.E(0x3B, 0x05); a.D(scope + GridScopeOwner);
        a.J(0x75, "stock");
        a.E(0x83, 0x3D); a.D(memo + GridRepeatArmed); a.E(1);
        a.J(0x75, "stock");
        a.E(0x80, 0x3D); a.D(memo + GridMemoScopeBlocked); a.E(0);
        a.J(0x75, "stock");
        a.E(0x83, 0x3D); a.D(memo + GridMemoWriters); a.E(0);
        a.J(0x75, "stock");
        a.E(0xA1); a.D(scope + GridScopeWrites);
        a.E(0x3B, 0x05); a.D(state + TurboBatchPhase.Epoch);
        a.J(0x75, "stock");
        a.E(0xA1); a.D(state + TurboBatchPhase.Lifetime);
        a.E(0x3B, 0x05); a.D(state + TurboBatchPhase.CapturedLifetime);
        a.J(0x75, "stock");

        a.E(0x53, 0x56, 0x57, 0x55);
        a.E(0x8B, 0x54, 0x24, 36, 0x80, 0x7A, 8, 0);
        a.J(0x75, "reject");
        a.E(0x8B, 0x32, 0x8B, 0x7A, 4, 0x85, 0xF6);
        a.J(0x74, "reject");
        a.E(0x85, 0xFF);
        a.J(0x74, "reject");
        Action<byte> slot = modrm => {
            a.E(0x8B, modrm, 0xC1, 0xEB, 4, 0x81, 0xE3); a.D(TurboBatchPhase.TableSlots - 1);
            a.E(0xC1, 0xE3, TurboBatchPhase.EntryShift, 0x81, 0xC3); a.D(state + TurboBatchPhase.Tables);
        };
        slot(0xDE); // ebx = table slot for esi
        a.E(0x39, 0x33);
        a.J(0x75, "reject");
        a.E(0x8B, 0x86); a.D(0xDC);
        a.E(0x39, 0x43, 4);
        a.J(0x75, "reject");
        a.E(0x8B, 0x6B, 12, 0x85, 0xED);
        a.J(0x74, "reject");
        a.E(0x8B, 0x44, 0x24, 20, 0x8B, 0x08, 0x39, 0x4B, 16);
        a.J(0x75, "reject");
        a.E(0x8B, 0x48, 4, 0x39, 0x4B, 20);
        a.J(0x75, "reject");
        a.E(0x8B, 0x44, 0x24, 24, 0x8B, 0x08, 0x39, 0x4B, 24);
        a.J(0x75, "reject");
        a.E(0x39, 0x48, 4);
        a.J(0x75, "reject");
        a.E(0x83, 0xF9, 3);
        a.J(0x7E, "axis");
        a.E(0x83, 0x7C, 0x24, 28, 0);
        a.J(0x75, "reject");
        a.L("axis");
        a.E(0x8B, 0x44, 0x24, 32, 0x39, 0x43, 28);
        a.J(0x75, "reject");
        a.E(0x8B, 0x86); a.D(0x454);
        a.E(0x39, 0x43, 32);
        a.J(0x75, "reject");
        slot(0xDF); // ebx = table slot for edi
        a.E(0x39, 0x3B);
        a.J(0x75, "reject");
        a.E(0x8B, 0x87); a.D(0xDC);
        a.E(0x39, 0x43, 4);
        a.J(0x75, "reject");
        a.E(0x8B, 0x43, 8, 0x0F, 0xA3, 0x45, 0);
        a.J(0x73, "reject"); // Only skip a proven positive. Misses stay on the stock path.
        a.E(0xFF, 0x05); a.D(state + TurboBatchPhase.Probes);
        a.E(0x83, 0x3D); a.D(state + TurboBatchPhase.Probes); a.E(1);
        a.J(0x74, "canary");
        a.E(0xF7, 0x05); a.D(state + TurboBatchPhase.Probes); a.D(sampleMask);
        a.J(0x74, "canary");
        a.E(0xFF, 0x05); a.D(state + TurboBatchPhase.Hits);
        a.E(0xC6, 0x42, 8, 1, 0x31, 0xC0, 0x5D, 0x5F, 0x5E, 0x5B, 0xC3);
        a.L("canary");
        a.E(0x8B, 0xF2);
        for (int i = 0; i < 5; ++i) a.E(0xFF, 0x74, 0x24, 36);
        a.Rel(0xE8, stock);
        a.E(0x83, 0xC4, 20, 0x80, 0x7E, 8, 1);
        a.J(0x74, "return");
        a.E(0xC7, 0x05); a.D(state + TurboBatchPhase.Ready); a.D(0);
        a.E(0xC7, 0x05); a.D(state + TurboBatchPhase.Fused); a.D(1);
        a.L("return");
        a.E(0x5D, 0x5F, 0x5E, 0x5B, 0xC3);
        a.L("reject");
        a.E(0x5D, 0x5F, 0x5E, 0x5B);
        a.L("stock");
        a.Rel(0xE9, stock);
        return a.Done(0x300);
    }
#endif
}
