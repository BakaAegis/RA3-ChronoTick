#if RA3_V01_RELEASE && RA3_V02_TURBO
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;

static partial class Program
{
    sealed unsafe class TurboPairArena
    {
        const int Buckets = 0x493, Rows = 128, Stride = 64, SlotLive = 44, Rank = 48;
        const int MaxBlocks = 8192, BlockBytes = Rows * Stride;
        const uint TableOffset = 0xAE10;
        const int RecycleKind = 2;
        const uint StockRecycle = 0x997D60;
        public const uint InitializeSite = 0x623CB1;
        public const string Kill = "RA3TurboPair.kill";
        public static readonly uint[] Sites = { 0x9985E0, 0x9982B0, 0x998E47, 0x998330,
            0x998010, 0x9980E0, 0x9987B0, 0x997DD6 };
        static readonly int[] Prefixes = { 10, 5, 5, 5, 6, 5, 5, 6 };
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate uint Operation(uint kind, uint self, uint argument);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        delegate void Visit(uint manager, uint block, uint count);

        sealed class Bucket
        {
            public readonly List<uint> Blocks = new List<uint>();
            public int Used;
        }

        readonly Bucket[] buckets = Enumerable.Range(0, Buckets).Select(_ => new Bucket()).ToArray();
        readonly Dictionary<ulong, List<uint>> keys = new Dictionary<ulong, List<uint>>();
        readonly Dictionary<uint, HashSet<uint>> endpoints = new Dictionary<uint, HashSet<uint>>();
        readonly HashSet<uint> dirty = new HashSet<uint>();
        readonly List<uint> ordered = new List<uint>();
        readonly Stack<uint> freeBlocks = new Stack<uint>();
        readonly int[] limits = new int[Buckets];
        readonly Operation operation;
        readonly Visit visit;
        readonly Action<string> log;
        readonly Func<uint> findManager;
        readonly string kill;
        readonly bool freshWorlds;
        readonly TurboImage layout;
        readonly uint owner = GetCurrentThreadId(), active, storage;
        readonly uint stub, callback;
        uint current, previousCleared, constructed;
        int blocks, generation, dispatching;
        volatile bool armed;
        int sweeps, cleanups, births, removals, peak, live;
        public Action<bool> OnWorld;
        public bool Armed { get { return armed; } }
        public uint AuthorityAddress { get { return active; } }

        public TurboPairArena(byte[] image, string dir, Action<string> log,
            Func<uint> manager = null, uint constant = 0, uint[] fixtureExits = null,
            bool freshWorlds = false, TurboImage layout = null)
        {
            this.layout = layout = layout ?? TurboImage.Trainer;
            this.log = log;
            this.freshWorlds = freshWorlds;
            findManager = manager ?? FindManager;
            kill = Path.Combine(dir, Kill);
            if (File.Exists(kill)) throw new InvalidOperationException("Pair kill switch present.");
            var code = VirtualAlloc(IntPtr.Zero, (UIntPtr)0x2000, MEM_COMMIT | MEM_RESERVE, 4);
            var mode = VirtualAlloc(IntPtr.Zero, (UIntPtr)12, MEM_COMMIT | MEM_RESERVE, 4);
            var arena = VirtualAlloc(IntPtr.Zero, (UIntPtr)(MaxBlocks * BlockBytes), MEM_RESERVE, 4);
            if (code == IntPtr.Zero || mode == IntPtr.Zero || arena == IntPtr.Zero)
                throw new InvalidOperationException("Pair arena reservation failed.");
            active = ReleaseVa(mode);
            storage = ReleaseVa(arena);
            stub = ReleaseVa(code);
            operation = Invoke;
            callback = ReleaseVa(Marshal.GetFunctionPointerForDelegate(operation));
            for (int i = 0; i < Sites.Length; ++i)
            {
                // The recycle loop jumps back to StockRecycle + 4, so hook its caller.
                uint target = fixtureExits != null ? fixtureExits[i] : layout.Pair(i == RecycleKind ? StockRecycle : Sites[i]);
                var prefix = fixtureExits != null || i == RecycleKind
                    ? new byte[0] : ReleaseSlice(image, target, Prefixes[i]);
                uint at = EntryAddress(i);
                Emit(at, BuildEntry(at, target, prefix, active, callback, i, freshWorlds));
            }
            uint native = stub + 0x800;
            Emit(native, BuildVisit(native, image, constant == 0 ? layout.PairConstant : constant, layout));
            uint old;
            if (!VirtualProtect(code, (UIntPtr)0x2000, 0x20, out old))
                throw new InvalidOperationException("Pair code protection failed.");
            FlushCode(IntPtr.Zero);
            visit = (Visit)Marshal.GetDelegateForFunctionPointer(Ra3Address(native), typeof(Visit));
        }

        static void Emit(uint at, byte[] bytes) { Marshal.Copy(bytes, 0, Ra3Address(at), bytes.Length); }
        static uint ReadWord(uint at) { return *(uint*)at; }
        static void Put(uint at, uint value) { *(uint*)at = value; }
        static ulong Key(uint at) { return (ulong)ReadWord(at + 8) << 32 | ReadWord(at + 12); }
        static int BucketIndex(ulong key) { return (int)(unchecked(((uint)(key >> 32) << 16) + (uint)key) % Buckets); }

        uint FindManager()
        {
            var process = GetCurrentProcess();
            var bytes = new byte[4];
            uint root, manager;
            return ReadProbeWord(process, layout.CollisionRoot, bytes, out root) && root >= 0x10000 && root <= uint.MaxValue - 0x2C &&
                ReadProbeWord(process, root + 0x28, bytes, out manager) ? manager : 0;
        }

        bool EmptyStockTable(uint manager)
        {
            if (manager < 0x10000 || manager > uint.MaxValue - 0xC070) return false;
            var bytes = new byte[Buckets * 4 + 4];
            UIntPtr read;
            return ReadProcessMemory(GetCurrentProcess(), Ra3Address(manager + TableOffset), bytes,
                (UIntPtr)bytes.Length, out read) && read.ToUInt32() == bytes.Length && bytes.All(b => b == 0);
        }

        public void AddPatches(byte[] image, Dictionary<uint, byte[]> originals, Dictionary<uint, byte[]> patches)
        {
            if (CallTarget(image, layout.Pair(Sites[RecycleKind])) != layout.Pair(StockRecycle))
                throw new InvalidDataException("Unexpected Pair recycle caller target.");
            foreach (var region in new[] { Tuple.Create(layout.Pair(0x9980E0), PairDispatchBytes), Tuple.Create(layout.PairConstant, 4) })
                if (!ReleaseSlice(image, region.Item1, region.Item2)
                    .SequenceEqual(Read(GetCurrentProcess(), region.Item1, region.Item2)))
                    throw new InvalidDataException("Pair callback body or constant differs.");
            for (int i = 0; i < Sites.Length; ++i)
            {
                uint site = layout.Pair(Sites[i]);
                if (originals.ContainsKey(site) || patches.ContainsKey(site) ||
                    !ReleaseSlice(image, site, Prefixes[i]).SequenceEqual(Read(GetCurrentProcess(), site, Prefixes[i])))
                    throw new InvalidDataException("Pair hook bytes differ.");
            }
            for (int i = 0; i < Sites.Length; ++i)
            {
                uint site = layout.Pair(Sites[i]);
                originals.Add(site, ReleaseSlice(image, site, Prefixes[i]));
                patches.Add(site, RedirectAt(i, site));
            }
        }

        public void Request() { Put(active + 4, 1); }
        public void Cancel() { Put(active + 4, 0); }
        public bool CanLockExistingWorld()
        {
            return !freshWorlds && !armed && !Requested && GetCurrentThreadId() == owner &&
                !File.Exists(kill) && EmptyStockTable(findManager());
        }

        public bool LockExistingWorld()
        {
            if (freshWorlds || armed || Requested || GetCurrentThreadId() != owner || File.Exists(kill)) return false;
            uint manager = findManager();
            if (!EmptyStockTable(manager)) return false;
            Arm(manager);
            return true;
        }

        void Arm(uint manager)
        {
            current = manager;
            Put(active, 1);
            armed = true;
        }

        bool Requested { get { return ReadWord(active + 4) == 1; } }
        public uint EntryAddress(int kind) { return stub + (uint)(kind * 0x100); }
        public byte[] RedirectAt(int kind, uint at)
        {
            return ReleaseRel(at, EntryAddress(kind), kind == RecycleKind ? (byte)0xE8 : (byte)0xE9, Prefixes[kind]);
        }

        public uint WorldBridge(uint resume)
        {
            uint at = stub + 0x1400;
            var a = new Asm(at);
            a.E(0x9C, 0x83, 0x3D); a.D(active + 4); a.E(1);
            a.J(0x75, "resume");
            EmitPairCall(a, callback, 8, 0);
            a.L("resume");
            a.E(0x9D);
            a.Rel(0xE9, resume);
            // The bridge occupies its own page, populated before the patch transaction.
            uint old;
            if (!VirtualProtect(Ra3Address(at), (UIntPtr)0x100, 4, out old))
                throw new InvalidOperationException("Pair world bridge write protection failed.");
            Emit(at, a.Done(0x100));
            if (!VirtualProtect(Ra3Address(at), (UIntPtr)0x100, old, out old))
                throw new InvalidOperationException("Pair world bridge execute protection failed.");
            FlushCode(IntPtr.Zero);
            return at;
        }

        void Post(uint endpoint, uint row)
        {
            HashSet<uint> set;
            if (!endpoints.TryGetValue(endpoint, out set)) endpoints.Add(endpoint, set = new HashSet<uint>());
            set.Add(row);
        }

        void Unpost(uint endpoint, uint row)
        {
            var set = endpoints[endpoint];
            set.Remove(row);
            if (set.Count == 0) endpoints.Remove(endpoint);
        }

        uint Insert(uint input)
        {
            ulong key = Key(input);
            int id = BucketIndex(key);
            var bucket = buckets[id];
            if (bucket.Used % Rows == 0)
            {
                uint block;
                if (freeBlocks.Count != 0) block = freeBlocks.Pop();
                else
                {
                    if (blocks == MaxBlocks) throw new InvalidDataException("Pair arena record budget exhausted.");
                    block = storage + (uint)(blocks++ * BlockBytes);
                    if (VirtualAlloc(Ra3Address(block), (UIntPtr)BlockBytes, MEM_COMMIT, 4) == IntPtr.Zero)
                        throw new InvalidDataException("Pair arena commit failed.");
                }
                bucket.Blocks.Add(block);
            }
            int index = bucket.Used++;
            uint at = bucket.Blocks[index / Rows] + (uint)(index % Rows * Stride);
            uint left = ReadWord(input), right = ReadWord(input + 4);
            if (left < 0x10000 || right < 0x10000 || ReadWord(left) != current || ReadWord(right) != current)
                throw new InvalidDataException("Invalid pair endpoint.");
            for (int i = 0; i < SlotLive; i += 4) Put(at + (uint)i, ReadWord(input + (uint)i));
            if (++generation == 0) throw new InvalidDataException("Pair generation exhausted.");
            Put(at + SlotLive, unchecked((uint)generation));
            Put(at + Rank, ((uint)id << 21) | (uint)index);
            List<uint> values;
            if (!keys.TryGetValue(key, out values)) keys.Add(key, values = new List<uint>());
            values.Add(at);
            Post(left, at);
            if (left != right) Post(right, at);
            births++;
            peak = Math.Max(peak, ++live);
            return at;
        }

        void Retire(uint row, List<uint> values, ulong key)
        {
            uint left = ReadWord(row), right = ReadWord(row + 4);
            Put(row + SlotLive, 0);
            Unpost(left, row);
            if (right != left) Unpost(right, row);
            values.Remove(row);
            if (values.Count == 0) keys.Remove(key);
            removals++;
            live--;
        }

        void Remove(uint input)
        {
            ulong key = Key(input);
            List<uint> values;
            if (keys.TryGetValue(key, out values))
                Retire(values[values.Count - 1], values, key);
        }

        void Reset()
        {
            if (dispatching != 0) throw new InvalidDataException("Pair reset reentered dispatch.");
            foreach (var bucket in buckets)
            {
                bucket.Used = 0;
                bucket.Blocks.Clear();
            }
            blocks = live = 0;
            freeBlocks.Clear();
            keys.Clear();
            endpoints.Clear();
            dirty.Clear();
            ordered.Clear();
        }

        static int ByRank(uint a, uint b)
        {
            uint left = ReadWord(a + Rank), right = ReadWord(b + Rank);
            int bucket = (left >> 21).CompareTo(right >> 21);
            return bucket != 0 ? bucket : right.CompareTo(left);
        }

        void Cleanup()
        {
            cleanups++;
            dirty.Clear();
            ordered.Clear();
            foreach (var endpoint in endpoints)
                if (ReadWord(endpoint.Key + 0x14) != 0) dirty.UnionWith(endpoint.Value);
            ordered.AddRange(dirty);
            ordered.Sort(ByRank);
            foreach (uint row in ordered)
            {
                if (ReadWord(ReadWord(row) + 4) != 0 && ReadWord(ReadWord(row + 4) + 4) != 0)
                    Put(row + 0x10, 0);
                else
                {
                    ulong key = Key(row);
                    Retire(row, keys[key], key);
                }
            }
            Put(current + 0xC060, 0x492);
            Put(current + 0xC064, 0);
            if (blocks - freeBlocks.Count > Buckets + (2 * live / Rows)) Repack();
        }

        void Repack()
        {
            if (dispatching != 0) throw new InvalidDataException("Pair compaction reentered dispatch.");
            // Rows are borrowed by native notifications only during Dispatch.
            for (int id = 0; id < Buckets; ++id)
            {
                var bucket = buckets[id];
                int kept = 0;
                for (int from = 0; from < bucket.Used; ++from)
                {
                    uint row = bucket.Blocks[from / Rows] + (uint)(from % Rows * Stride);
                    if (ReadWord(row + SlotLive) == 0) continue;
                    if (kept != from)
                    {
                        uint at = bucket.Blocks[kept / Rows] + (uint)(kept % Rows * Stride);
                        uint left = ReadWord(row), right = ReadWord(row + 4);
                        for (int i = 0; i <= SlotLive; i += 4) Put(at + (uint)i, ReadWord(row + (uint)i));
                        Put(at + Rank, ((uint)id << 21) | (uint)kept);
                        var chain = keys[Key(row)];
                        int index = chain.IndexOf(row);
                        if (index < 0) throw new InvalidDataException("Missing pair compaction key.");
                        chain[index] = at;
                        Unpost(left, row);
                        Post(left, at);
                        if (right != left) { Unpost(right, row); Post(right, at); }
                    }
                    kept++;
                }
                int needed = (kept + Rows - 1) / Rows;
                for (int i = bucket.Blocks.Count - 1; i >= needed; --i)
                {
                    freeBlocks.Push(bucket.Blocks[i]);
                    bucket.Blocks.RemoveAt(i);
                }
                bucket.Used = kept;
            }
        }

        void Dispatch()
        {
            if (dispatching != 0) throw new InvalidDataException("Recursive pair dispatch.");
            dispatching++;
            try
            {
                for (int i = 0; i < buckets.Length; ++i) limits[i] = buckets[i].Used;
                for (int i = 0; i < buckets.Length; ++i)
                {
                    var bucket = buckets[i];
                    if (limits[i] == 0) continue;
                    Put(current + 0xC060, (uint)i);
                    for (int end = limits[i]; end != 0;)
                    {
                        int block = (end - 1) / Rows;
                        visit(current, bucket.Blocks[block], (uint)(end - block * Rows));
                        end = block * Rows;
                    }
                }
                sweeps++;
                Put(current + 0xC060, 0x492);
                Put(current + 0xC064, 0);
            }
            finally { dispatching--; }
        }

        uint Invoke(uint kind, uint self, uint argument)
        {
            try
            {
                if (GetCurrentThreadId() != owner)
                {
                    if (armed || freshWorlds) throw new InvalidDataException("Pair operation on foreign thread.");
                    return 0;
                }
                if (kind == 8)
                {
                    if (!Requested || previousCleared == 0) return 0;
                    uint managerAtInit = findManager();
                    bool ok = !armed && (managerAtInit == constructed || managerAtInit == previousCleared) &&
                        !File.Exists(kill) && EmptyStockTable(managerAtInit);
                    Cancel();
                    if (ok) Arm(managerAtInit);
                    previousCleared = constructed = 0;
                    if (OnWorld != null) OnWorld(ok);
                    return 0;
                }
                if (kind == 6)
                {
                    if (armed) throw new InvalidDataException("New pair manager while old authority remains active.");
                    if (freshWorlds)
                    {
                        // The pinned constructor initializes the new table immediately after this bridge.
                        if (File.Exists(kill)) throw new InvalidOperationException("Pair kill switch requested before world initialization.");
                        Arm(self);
                        log("Turbo Pair: locked at fresh manager construction.");
                    }
                    else if (Requested && previousCleared != 0) constructed = self;
                    return 0;
                }
                if (kind == 7)
                {
                    if (armed && endpoints.ContainsKey(self))
                    {
                        if (ReadWord(self) != current) throw new InvalidDataException("Pair endpoint owner differs.");
                        HashSet<uint> set;
                        while (endpoints.TryGetValue(self, out set))
                        {
                            uint row = set.First();
                            ulong key = Key(row);
                            Retire(row, keys[key], key);
                        }
                    }
                    return 0;
                }
                uint manager = kind < 4 ? self - TableOffset : self;
                if (!armed)
                {
                    if (kind == 3 && Requested && manager == ReadWord(active + 8)) previousCleared = manager;
                    return 0;
                }
                if (manager != current) throw new InvalidDataException("Unexpected pair manager.");
                switch (kind)
                {
                    case 0: return Insert(argument);
                    case 1: Remove(argument); break;
                    case 2: Reset(); break;
                    case 3:
                        Reset();
                        if (argument == layout.Pair(0x998874))
                        {
                            Put(active, 0);
                            armed = false;
                            current = 0;
                        }
                        break;
                    case 4:
                        if (File.Exists(kill)) throw new InvalidOperationException("Pair kill switch requested; match aborted.");
                        Cleanup();
                        break;
                    case 5: Dispatch(); break;
                }
                return 0;
            }
            catch (Exception ex)
            {
                try { log("Turbo Pair fault: " + ex.Message); }
                catch { }
                Environment.FailFast("RA3 Turbo Pair: " + ex.Message);
                return 0;
            }
        }

        public int[] Counters()
        {
            return new[] {
                Volatile.Read(ref sweeps), Volatile.Read(ref cleanups), Volatile.Read(ref births),
                Volatile.Read(ref removals), Volatile.Read(ref peak) };
        }

        public string LiveStatus()
        {
            var counters = Counters();
            return string.Format(" pair_active={0}; pair_sweeps={1}; pair_cleanups={2}; pair_births={3}; pair_removals={4}; pair_peak={5}.",
                Armed ? 1 : 0, counters[0], counters[1], counters[2], counters[3], counters[4]);
        }

        static byte[] BuildEntry(uint at, uint original, byte[] prefix, uint active, uint callback, int kind, bool freshWorlds)
        {
            var a = new Asm(at);
            a.E(0x83, 0x3D); a.D(active); a.E(1);
            a.J(0x74, "replace");
            if (kind == 6 && freshWorlds)
                EmitPairCall(a, callback, kind, 0);
            else if (kind == 3 || kind == 6)
            {
                a.E(0x83, 0x3D); a.D(active + 4); a.E(1);
                a.J(0x75, "stock");
                EmitPairCall(a, callback, kind, kind == 3 ? (byte)0x20 : (byte)0);
            }
            if (kind == 4) { a.E(0x89, 0x0D); a.D(active + 8); }
            a.L("stock");
            a.E(prefix);
            a.Rel(0xE9, original + (uint)prefix.Length);
            a.L("replace");
            EmitPairCall(a, callback, kind, kind <= 1 ? (byte)0x24 : kind == 3 ? (byte)0x20 : (byte)0);
            if (kind != 6 && kind != 7)
            {
                if (kind <= 1) a.E(0xC2, 4, 0);
                else a.E(0xC3);
            }
            else a.J(0xEB, "stock");
            return a.Done(0xC0);
        }

        static void EmitPairCall(Asm a, uint callback, int kind, byte argument)
        {
            // Preserve the engine FP state across the managed bridge.
            a.E(0x60, 0x8B, 0xEC, 0x81, 0xEC); a.D(544);
            a.E(0x83, 0xE4, 0xF0, 0x0F, 0xAE, 0x04, 0x24);
            if (argument != 0) a.E(0xFF, 0x75, argument);
            else a.E(0x6A, 0);
            a.E(0x51, 0x6A, (byte)kind, 0xB8); a.D(callback);
            a.E(0xFF, 0xD0);
            if (kind == 0) a.E(0x89, 0x45, 0x1C);
            a.E(0x0F, 0xAE, 0x0C, 0x24, 0x8B, 0xE5, 0x61);
        }

        static byte[] BuildVisit(uint at, byte[] image, uint constant, TurboImage layout)
        {
            var stock = VerifiedPairDispatchBody(image, layout.Pair(0x9980E0), layout.PairConstant);
            var code = new byte[0x600];
            Array.Copy(stock, code, stock.Length);
            Array.Copy(BitConverter.GetBytes(constant), 0, code, PairDispatchConstant + 4, 4);
            Action<int, byte[]> emit = (offset, bytes) => Array.Copy(bytes, 0, code, offset, bytes.Length);
            var a = new Asm(at);
            a.E(0x83, 0xEC, 0x0C, 0x53, 0x55, 0x56, 0x57, 0x8B, 0x6C, 0x24, 32);
            a.E(0x8B, 0x74, 0x24, 36, 0x8B, 0x44, 0x24, 40, 0xC1, 0xE0, 6, 0x01, 0xC6);
            a.Rel(0xE9, at + 0x20);
            emit(0, a.Done(0x20));
            a = new Asm(at + 0x20);
            a.L("next");
            a.E(0x3B, 0x74, 0x24, 36);
            a.E(0x0F); a.Rel(0x84, at + 0x15C);
            a.E(0x83, 0xEE, 64, 0x83, 0x7E, SlotLive, 0);
            a.J(0x74, "next");
            a.Rel(0xE9, at + 0x72);
            emit(0x20, a.Done(0x52));

            // Foreign calls can invalidate an endpoint or tombstone a borrowed row.
            // Keep EAX (the native getter result) and rebuild the live interface/vtable.
            Action<Asm> guard = g => {
                g.E(0x83, 0x7E, SlotLive, 0);
                g.J(0x74, "invalid");
                g.E(0x8B, 0x0E, 0x83, 0x79, 4, 0);
                g.J(0x74, "invalid");
                g.E(0x8B, 0x56, 4, 0x83, 0x7A, 4, 0);
                g.J(0x74, "invalid");
            };
            Action<int, int, int, bool, Action<Asm>> detour = (offset, length, extra, pendingVectors, tail) => {
                var jump = new Asm(at + (uint)offset);
                jump.Rel(0xE9, at + (uint)extra);
                emit(offset, jump.Done(length));
                var g = new Asm(at + (uint)extra);
                guard(g);
                tail(g);
                g.Rel(0xE9, at + (uint)(offset + length));
                g.L("invalid");
                if (pendingVectors) g.E(0x83, 0xC4, 8);
                g.Rel(0xE9, at + 0x20);
                emit(extra, g.Done(0x60));
            };
            detour(0xA3, 5, 0x180, true, g => g.E(0x8B, 0x49, 4, 0x8B, 0x39, 0x83, 0xC7, 0x20));
            detour(0xAD, 7, 0x200, false, g => g.E(stock.Skip(0xAD).Take(7).ToArray()));
            detour(0xE0, 8, 0x280, true, g => {
                g.E(0x8B, 0x49, 4, 0x8B, 0x11, 0x8B, 0x52, 0x24, 0x50, 0x8B, 0x06, 0x8B, 0x48, 4);
            });
            detour(0xEA, 6, 0x300, false, g => g.E(stock.Skip(0xEA).Take(6).ToArray()));
            detour(0x14C, 6, 0x380, true, g => {
                g.E(0x8B, 0x4A, 4, 0x8B, 0x11, 0x8B, 0x52, 0x24, 0x50, 0x8B, 0x46, 4);
            });
            return code;
        }
    }
}
#endif
