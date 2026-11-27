#if RA3_V02_TURBO
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;

static partial class Program
{
    const string TurboModeFile = "RA3Turbo.mode";
    const uint TurboQuerySite = 0x68ECEE;
    const int TurboInsert = 1, TurboUnlink = 2, TurboReset = 3, TurboQuery = 4, TurboDrop = 5;
    const int TurboTeardown = 6, TurboInitialize = 7;
    const int TurboSlots = 256, TurboCapacity = 4096, TurboProbeLimit = 32;
    const int TurboDirectoryBytes = TurboSlots * 4, TurboBucketBytes = TurboCapacity * 8;
    const uint TurboHash = 0x9E3779B1;
    static readonly byte[] TurboQueryBytes = { 0x8B, 0x40, 12, 0x85, 0xC0, 0x74, 0x1C };

    static bool SelectTurboShadow(string requested, string hash, bool disabled)
    {
        return !disabled && hash == ReleaseProfiles.Trainer.Hashes[0] &&
            string.Equals(requested, "turbo-shadow", StringComparison.Ordinal);
    }

    static bool SelectTurboAB(string requested, string hash, bool disabled)
    {
        return !disabled && hash == ReleaseProfiles.Trainer.Hashes[0] && requested == "turbo-ab";
    }

    static bool SelectCompatProfile(string requested, string hash, bool disabled)
    {
        return !disabled && requested == "compat-profile" && hash == ReleaseProfiles.Trainer.Hashes[0];
    }

    sealed class CompatProfile
    {
        public const int Armed = 0, Sequence = 4, Foreign = 8, Fault = 12;
        public const string KillFile = "RA3CompatProfile.kill";
        const uint First = 31661, Last = 31853;
        const int MaxWitnessReads = 4096;
        static readonly string[] PathNames = { "memo-bypass", "walk-fill", "walk-canary", "walk-other" };
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate void Witness(int path, uint unused, uint head, uint member);
        readonly Witness witness;
        readonly object sync = new object();
        readonly IntPtr process = GetCurrentProcess(), state;
        readonly byte[] word = new byte[4], bytes = new byte[12];
        readonly string output, kill;
        readonly Action<string> log;
        readonly uint scope, memo;
        readonly long[] anchors = new long[Last - First + 1];
        readonly int[,] samples = new int[4, 3];
        int witnesses, unreadable, observerBudget = MaxWitnessReads;
        long observerQpc;
        uint instance, last;
        bool done;
        public bool Pending { get { return !done; } }
        public readonly uint Address, ThreadId, Callback;

        public CompatProfile(string dir, uint scope, uint memo, Action<string> log)
        {
            this.scope = scope;
            this.memo = memo;
            this.log = log;
            kill = Path.Combine(dir, KillFile);
            output = Path.Combine(dir, "RA3CompatProfile." + Process.GetCurrentProcess().Id + "." +
                DateTime.UtcNow.ToString("yyyyMMddTHHmmssfffZ", CultureInfo.InvariantCulture));
            state = VirtualAlloc(IntPtr.Zero, (UIntPtr)16, MEM_COMMIT | MEM_RESERVE, 4);
            if (state == IntPtr.Zero) throw new InvalidOperationException("Could not allocate Compat profile state.");
            Address = ReleaseVa(state);
            ThreadId = GetCurrentThreadId();
            witness = Observe;
            Callback = ReleaseVa(Marshal.GetFunctionPointerForDelegate(witness));
        }

        int Read(uint va) { return Marshal.ReadInt32(Ra3Address(va)); }

        public void Range(string name, uint first, uint end)
        {
            log(string.Format(CultureInfo.InvariantCulture, "CompatProfile map: pid={0}; tid={1}; {2}=0x{3:X8}-0x{4:X8}",
                Process.GetCurrentProcess().Id, ThreadId, name, first, end));
        }

        void Observe(int path, uint unused, uint head, uint member)
        {
            long begin = Stopwatch.GetTimestamp();
            lock (sync)
            {
                if (Marshal.ReadInt32(state, Armed) != 1) return;
                try
                {
                    bool owned = unchecked((uint)Read(scope + GridScopeOwner)) == ThreadId;
                    bool unchanged = Read(scope + GridScopeWrites) == Read(scope + GridScopeStartWrites) &&
                        Read(memo + GridMemoWriters) == 0 &&
                        Marshal.ReadByte(Ra3Address(memo + GridMemoScopeBlocked)) == 0;
                    samples[path, owned ? (unchanged ? 0 : 1) : 2]++;
                    // Recheck a bounded subset of sampled memo positives; never substitute our result.
                    if (path != GridProfileMemo || !owned || !unchanged ||
                        (samples[path, 0] & 15) != 1 || observerBudget == 0) return;
                    while (head != 0 && observerBudget != 0)
                    {
                        observerBudget--;
                        UIntPtr length;
                        if (head < 0x10000 || head > uint.MaxValue - 12 ||
                            !ReadProcessMemory(process, Ra3Address(head), bytes, (UIntPtr)12, out length) ||
                            length.ToUInt32() != 12)
                        {
                            unreadable++;
                            return;
                        }
                        if (BitConverter.ToUInt32(bytes, 8) == member) { witnesses++; return; }
                        head = BitConverter.ToUInt32(bytes, 0);
                    }
                    if (head == 0) DisableForFault();
                    else unreadable++;
                }
                catch (Exception) { DisableForFault(); }
                finally { observerQpc += Stopwatch.GetTimestamp() - begin; }
            }
        }

        void DisableForFault()
        {
            Marshal.WriteInt32(state, Fault, 1);
            Marshal.WriteInt32(state, Armed, 0);
        }

        public void Poll(int memoArmed)
        {
            if (done) return;
            if (File.Exists(kill)) { Stop("observer kill switch"); return; }
            if (Marshal.ReadInt32(state, Foreign) != 0) { Stop("foreign thread"); return; }
            if (Marshal.ReadInt32(state, Fault) != 0) { Stop("observer witness rejected"); return; }
            if (memoArmed != 1) { Stop("incumbent memo disarmed"); return; }
            LogicProbeSample sample;
            if (TryReadLogicProbeSample(process, word, out sample)) ObserveFrame(sample);
        }

        public void ObserveFrame(LogicProbeSample sample)
        {
            if (done || sample.Frame == uint.MaxValue) return;
            if (last == 0)
            {
                if (sample.Frame < First) return;
                if (sample.Frame != First) { Stop("missed first frame"); return; }
                instance = sample.Instance;
                anchors[0] = sample.Qpc;
                last = First;
                Marshal.WriteInt32(state, Armed, 1);
                return;
            }
            if (sample.Instance != instance || sample.Frame < last || sample.Frame > last + 1)
            { Stop("logic instance changed or frame skipped"); return; }
            if (sample.Frame == last) return;
            if (sample.Qpc <= anchors[last - First] || sample.Qpc - anchors[last - First] > Stopwatch.Frequency / 2)
            { Stop("nonmonotonic or paused frame"); return; }
            last = sample.Frame;
            anchors[last - First] = sample.Qpc;
            if (last == Last) Stop(null);
        }

        public void Stop(string reason)
        {
            if (done) return;
            done = true;
            Marshal.WriteInt32(state, Armed, 0);
            lock (sync)
            {
                if (reason == null && (Marshal.ReadInt32(state, Foreign) != 0 || Marshal.ReadInt32(state, Fault) != 0))
                    reason = "observer fused before window close";
                if (reason == null && Marshal.ReadInt32(state, Sequence) == 0)
                    reason = "no chain entries";
                var inv = CultureInfo.InvariantCulture;
                try
                {
                    using (var rows = new StreamWriter(output + ".logic.csv"))
                    {
                        rows.WriteLine("qpc,logic_instance,logic_frame");
                        for (uint f = First; f <= last; f++)
                            rows.WriteLine(string.Format(inv, "{0},{1},{2}", anchors[f - First], instance, f));
                    }
                    using (var rows = new StreamWriter(output + ".shadow.csv"))
                    {
                        rows.WriteLine("path,covered_epoch_unchanged,covered_epoch_changed_or_blocked,no_owner,movement,combat,freeze");
                        for (int i = 0; i < PathNames.Length; i++)
                            rows.WriteLine(string.Format(inv, "{0},{1},{2},{3},Unknown,Unknown,Unknown",
                                PathNames[i], samples[i, 0], samples[i, 1], samples[i, 2]));
                    }
                    log(string.Format(inv,
                        "CompatProfile {0}; frames={1}-{2}; TPS={3:F6}; chain_entries={4}; witnesses={5}; bounded_or_unreadable={6}; observer_qpc={7}; frequency={8}; files={9}.*.csv",
                        reason == null ? "complete" : "invalid: " + reason, First, last,
                        reason == null ? (Last - First) * (double)Stopwatch.Frequency / (anchors[Last - First] - anchors[0]) : 0,
                        unchecked((uint)Marshal.ReadInt32(state, Sequence)), witnesses, unreadable,
                        observerQpc, Stopwatch.Frequency, output));
                }
                catch (Exception ex) { log("CompatProfile export failed: " + ex.GetType().Name); }
            }
        }
    }

    sealed unsafe class TurboNativeTable
    {
        readonly IntPtr mem;
        readonly int* words;
        public readonly uint Address;

        public TurboNativeTable()
        {
            mem = VirtualAlloc(IntPtr.Zero, (UIntPtr)(TurboDirectoryBytes + TurboSlots * TurboBucketBytes),
                MEM_COMMIT | MEM_RESERVE, 4);
            if (mem == IntPtr.Zero) throw new InvalidOperationException("Could not allocate native table.");
            Address = unchecked((uint)mem.ToInt32());
            words = (int*)mem.ToPointer();
        }

        static int Bucket(uint key) { return (int)(unchecked((key >> 2) * TurboHash) >> 24); }
        int* Row(int bucket) { return words + TurboSlots + bucket * TurboCapacity * 2; }

        public void Reset()
        {
            for (int i = 0; i < TurboSlots; i++) words[i] = 0;
        }

        public void Drop(uint key)
        {
            int bucket = Bucket(key);
            if ((uint)words[bucket] == key) words[bucket] = 0;
        }

        public bool Publish(uint key, IEnumerable<uint> ids)
        {
            int bucket = Bucket(key);
            if (words[bucket] != 0) return false;
            int* row = Row(bucket);
            for (int i = 0; i < TurboCapacity; i++) row[i * 2 + 1] = 0;
            foreach (uint id in ids)
                if (!Set(row, id, true)) return false;
            words[bucket] = unchecked((int)key);
            return true;
        }

        public void Change(uint key, uint id, bool present)
        {
            int bucket = Bucket(key);
            if ((uint)words[bucket] == key && !Set(Row(bucket), id, present))
                words[bucket] = 0;
        }

        static bool Set(int* row, uint id, bool present)
        {
            int slot = (int)(unchecked(id * TurboHash) >> 20), free = -1;
            for (int i = 0; i < TurboProbeLimit; i++, slot = (slot + 1) & (TurboCapacity - 1))
            {
                int ordinal = row[slot * 2 + 1];
                if (ordinal == 1 && (uint)row[slot * 2] == id)
                {
                    if (!present) row[slot * 2 + 1] = 2;
                    return true;
                }
                if (ordinal != 1 && free == -1) free = slot;
                if (ordinal == 0) break;
            }
            if (!present || free == -1) return false;
            row[free * 2] = unchecked((int)id);
            row[free * 2 + 1] = 1;
            return true;
        }
    }

    sealed class TurboMembership
    {
        public delegate bool ReadNode(uint address, out uint next, out uint id);
        const int CellLimit = 256, NodeLimit = 4096;
        sealed class Bucket
        {
            public uint Key;
            public readonly Dictionary<uint, int> Ids = new Dictionary<uint, int>();
            public readonly HashSet<uint> Addresses = new HashSet<uint>();
            public int Nodes;
        }
        struct Node
        {
            public Bucket Bucket;
            public uint Id;
        }

        readonly Dictionary<uint, Bucket> cells = new Dictionary<uint, Bucket>();
        readonly Dictionary<uint, Node> nodes = new Dictionary<uint, Node>();
        readonly List<KeyValuePair<uint, uint>> scratch = new List<KeyValuePair<uint, uint>>();
        readonly HashSet<uint> seen = new HashSet<uint>();
        readonly Dictionary<uint, int> audit = new Dictionary<uint, int>();
        readonly TurboNativeTable native;
        public int Seeds, Inserts, Unlinks, Resets, Uncovered, Checks, Hits, Misses, Full, Rejects;
        public TurboMembership(TurboNativeTable native = null) { this.native = native; }

        bool Scan(uint head, ReadNode read)
        {
            scratch.Clear();
            seen.Clear();
            while (head != 0)
            {
                uint next, id;
                if (scratch.Count == NodeLimit || !seen.Add(head) || !read(head, out next, out id))
                    return false;
                scratch.Add(new KeyValuePair<uint, uint>(head, id));
                head = next;
            }
            return true;
        }

        void Add(Bucket bucket, uint address, uint id)
        {
            int count;
            bucket.Ids.TryGetValue(id, out count);
            bucket.Ids[id] = count + 1;
            nodes.Add(address, new Node { Bucket = bucket, Id = id });
            bucket.Addresses.Add(address);
            bucket.Nodes++;
            if (native != null && count == 0) native.Change(bucket.Key, id, true);
        }

        public bool Update(int kind, uint key, uint address, ReadNode read)
        {
            if (kind == TurboReset)
            {
                Resets++;
                cells.Clear();
                nodes.Clear();
                if (native != null) native.Reset();
                return true;
            }
            if (kind == TurboDrop)
            {
                for (uint offset = 0; offset < 20; offset += 4)
                {
                    Bucket dropped;
                    if (!cells.TryGetValue(key + offset, out dropped)) continue;
                    foreach (uint member in dropped.Addresses) nodes.Remove(member);
                    cells.Remove(key + offset);
                    if (native != null) native.Drop(key + offset);
                }
                return true;
            }
            Node node;
            if (kind == TurboUnlink)
            {
                if (!nodes.TryGetValue(address, out node)) { Uncovered++; return true; }
                var ids = node.Bucket.Ids;
                int count = ids[node.Id];
                if (count == 1)
                {
                    ids.Remove(node.Id);
                    if (native != null) native.Change(node.Bucket.Key, node.Id, false);
                }
                else ids[node.Id] = count - 1;
                node.Bucket.Nodes--;
                node.Bucket.Addresses.Remove(address);
                nodes.Remove(address);
                Unlinks++;
                return true;
            }
            Bucket bucket;
            bool tracked = cells.TryGetValue(key, out bucket);
            if (!tracked)
            {
                Uncovered++;
                return !nodes.ContainsKey(address);
            }
            uint next, id;
            if (address == 0 || nodes.ContainsKey(address) || bucket.Nodes == NodeLimit ||
                !read(address, out next, out id)) return false;
            Add(bucket, address, id);
            Inserts++;
            return true;
        }

        public bool Seed(uint key, uint head, ReadNode read)
        {
            if (cells.ContainsKey(key)) return true;
            if (head == 0 || cells.Count == CellLimit) { Uncovered++; return true; }
            if (!Scan(head, read)) { Rejects++; return true; }
            foreach (var record in scratch)
                if (nodes.ContainsKey(record.Key)) return false;
            var bucket = new Bucket { Key = key };
            foreach (var record in scratch) Add(bucket, record.Key, record.Value);
            cells.Add(key, bucket);
            if (native != null && !native.Publish(key, bucket.Ids.Keys)) Rejects++;
            Seeds++;
            return true;
        }

        public bool Has(uint key, uint id)
        {
            Bucket bucket;
            return cells.TryGetValue(key, out bucket) && bucket.Ids.ContainsKey(id);
        }

        public bool Compare(uint key, uint head, uint id, ReadNode read)
        {
            Bucket bucket;
            if (!cells.TryGetValue(key, out bucket)) return Seed(key, head, read);
            Checks++;
            bool prediction = bucket.Ids.ContainsKey(id);
            if (prediction) Hits++; else Misses++;
            if ((Checks & 31) == 1 || head == 0)
            {
                Full++;
                if (!Scan(head, read)) return false;
                if (scratch.Count != bucket.Nodes) return false;
                audit.Clear();
                foreach (var record in scratch)
                {
                    Node actual;
                    if (!nodes.TryGetValue(record.Key, out actual) || actual.Bucket != bucket ||
                        actual.Id != record.Value) return false;
                    int count;
                    audit.TryGetValue(record.Value, out count);
                    audit[record.Value] = count + 1;
                }
                if (audit.Count != bucket.Ids.Count) return false;
                foreach (var pair in audit)
                {
                    int count;
                    if (!bucket.Ids.TryGetValue(pair.Key, out count) || count != pair.Value) return false;
                }
                return true;
            }
            for (int n = 0; head != 0 && n < NodeLimit; n++)
            {
                uint next, member;
                if (!read(head, out next, out member)) return false;
                if (member == id) return prediction;
                head = next;
            }
            return head == 0 && !prediction;
        }
    }

    sealed class TurboTrial
    {
        public const int Observing = 0, Sampling = 4, Foreign = 8, Requested = 12,
            Bypasses = 16, CanaryChecks = 20, Mismatch = 24, StateBytes = 28;
        const int First = 31661, Last = 31853;
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate void Observer(int kind, uint key, uint node, uint value);
        readonly Observer observer;
        readonly TurboMembership table;
        readonly bool paired;
        readonly TurboPairArena pair;
        readonly TurboBatchPhase batch;
        readonly IntPtr process = GetCurrentProcess(), state;
        readonly byte[] nodeBytes = new byte[12], logicWord = new byte[4];
        readonly string dir;
        readonly Action<string> log;
        readonly TurboMembership.ReadNode reader;
        long start;
        uint logic, last;
        int phase, startBypasses, startCanaries, startSeeds, startUpdates;
        readonly long[] slices = new long[7];
        double compatRate, compatSpread;
        bool teardown;
        volatile bool waiting;
        volatile bool done;
        int[] pairStart;
        public bool Pending { get { return !done; } }
        public readonly uint Callback, Address, Tid, Native;

        public TurboTrial(string dir, Action<string> log, bool paired = false,
            TurboPairArena pair = null, TurboBatchPhase batch = null)
        {
            this.dir = dir;
            this.log = log;
            this.paired = paired;
            this.pair = pair;
            this.batch = batch;
            var native = paired ? new TurboNativeTable() : null;
            table = new TurboMembership(native);
            Native = native == null ? 0 : native.Address;
            state = VirtualAlloc(IntPtr.Zero, (UIntPtr)StateBytes, MEM_COMMIT | MEM_RESERVE, 4);
            if (state == IntPtr.Zero) throw new InvalidOperationException("Could not allocate Turbo observer state.");
            Address = unchecked((uint)state.ToInt32());
            Tid = GetCurrentThreadId();
            reader = ReadNode;
            observer = Observe;
            Callback = unchecked((uint)Marshal.GetFunctionPointerForDelegate(observer).ToInt32());
            if (pair != null) pair.OnWorld = OnPairWorld;
        }

        void OnPairWorld(bool accepted)
        {
            phase = 1;
            if (!accepted) done = true;
            waiting = false;
            log(accepted ? "Pair A/B: Pair locked at verified new world boundary (4 workers)."
                : "Pair A/B invalid: new world did not have a verified empty stock Pair table.");
        }

        public void Arm() { Marshal.WriteInt32(state, Observing, 1); }

        public bool ReadNode(uint address, out uint next, out uint id)
        {
            UIntPtr bytes;
            if (address >= 0x10000 && address <= uint.MaxValue - 12 &&
                ReadProcessMemory(process, Ra3Address(address), nodeBytes, (UIntPtr)12, out bytes) &&
                bytes.ToUInt32() == 12)
            {
                next = BitConverter.ToUInt32(nodeBytes, 0);
                id = BitConverter.ToUInt32(nodeBytes, 8);
                return true;
            }
            next = id = 0;
            return false;
        }

        public void Observe(int kind, uint key, uint node, uint value)
        {
            try
            {
                if (kind == TurboTeardown || kind == TurboInitialize)
                {
                    if (paired && waiting && kind == TurboTeardown) teardown = true;
                    if (paired && waiting && kind == TurboInitialize && teardown &&
                        Marshal.ReadInt32(state, Foreign) == 0 && Marshal.ReadInt32(state, Mismatch) == 0)
                    {
                        table.Update(TurboReset, 0, 0, reader);
                        phase = 1;
                        Arm();
                        waiting = false;
                        log("v0.2 A/B: Turbo locked at new grid initialization after teardown.");
                        return;
                    }
                    kind = TurboReset;
                }
                if (Marshal.ReadInt32(state, Observing) != 1) return;
                if (kind == TurboQuery ? (paired ? table.Seed(key, node, reader) : table.Compare(key, node, value, reader)) :
                    table.Update(kind, key, node, reader))
                    return;
                Marshal.WriteInt32(state, Mismatch, 1);
                Stop(string.Format(CultureInfo.InvariantCulture,
                    "differential failure: event={0}; slot=0x{1:X8}; node=0x{2:X8}; id={3}", kind, key, node, value));
            }
            catch (Exception ex)
            {
                Marshal.WriteInt32(state, Mismatch, 1);
                Stop(string.Format(CultureInfo.InvariantCulture,
                    "observer error: {0}; event={1}; slot=0x{2:X8}; node=0x{3:X8}",
                    ex.GetType().Name, kind, key, node));
            }
        }

        public void Stop(string reason, bool report = true)
        {
            waiting = false;
            Marshal.WriteInt32(state, Requested, 0);
            Marshal.WriteInt32(state, Observing, 0);
            if (report) log(string.Format(CultureInfo.InvariantCulture,
                "Turbo Shadow stopped: {0}; seeds={1}; inserts={2}; unlinks={3}; resets={4}; uncovered={5}; query_checks={6}; hits={7}; misses={8}; full_checks={9}; rejects={10}.",
                reason, table.Seeds, table.Inserts, table.Unlinks, table.Resets, table.Uncovered, table.Checks,
                table.Hits, table.Misses, table.Full, table.Rejects));
        }

        public void Poll(bool shadow, Action startEvidence = null)
        {
            if ((shadow || paired) && Marshal.ReadInt32(state, Foreign) != 0)
            {
                if (done && Marshal.ReadInt32(state, Observing) == 0) return;
                done = true;
                Stop("foreign simulation thread");
                return;
            }
            if ((shadow || paired) && File.Exists(Path.Combine(dir, "RA3TurboObservation.kill")))
            {
                if (done && Marshal.ReadInt32(state, Observing) == 0) return;
                done = true;
                Stop("observer kill switch");
                return;
            }
            if (done) return;
            if (paired && Marshal.ReadInt32(state, Mismatch) != 0)
            {
                done = true;
                Stop("native differential failure; A/B invalid");
                return;
            }
            LogicProbeSample sample;
            if (!TryReadLogicProbeSample(process, logicWord, out sample) || sample.Frame == uint.MaxValue) return;
            ObserveSample(sample, shadow, startEvidence);
        }

        public void ObserveSample(LogicProbeSample sample, bool shadow = false, Action startEvidence = null)
        {
            if (waiting)
            {
                if (sample.Frame >= First && sample.Frame < last)
                {
                    done = true;
                    if (pair != null) pair.Cancel();
                    Stop("reload did not traverse verified mode boundary");
                }
                return;
            }
            if (start == 0)
            {
                if (sample.Frame < First) return;
                if (sample.Frame == First)
                {
                    start = slices[0] = sample.Qpc; logic = sample.Instance; last = First;
                    if (startEvidence != null) startEvidence();
                    if (pair != null) pairStart = pair.Counters();
                    startBypasses = Marshal.ReadInt32(state, Bypasses);
                    startCanaries = Marshal.ReadInt32(state, CanaryChecks);
                    startSeeds = table.Seeds; startUpdates = table.Inserts + table.Unlinks;
                    return;
                }
            }
            else if (sample.Instance == logic && sample.Frame >= last && sample.Frame <= last + 1)
            {
                if (sample.Frame == last) return;
                last = sample.Frame;
                if ((last - First) % 32 == 0) slices[(last - First) / 32] = sample.Qpc;
                if (sample.Frame != Last) return;
                double rate = (Last - First) * (double)Stopwatch.Frequency / (sample.Qpc - start);
                if (paired || pair != null)
                {
                    double min = double.MaxValue, max = 0;
                    for (int i = 1; i < slices.Length; i++)
                    {
                        double slice = 32.0 * Stopwatch.Frequency / (slices[i] - slices[i - 1]);
                        min = Math.Min(min, slice); max = Math.Max(max, slice);
                    }
                    if (phase == 0)
                    {
                        compatRate = rate;
                        compatSpread = max - min;
                        start = 0;
                        waiting = true;
                        if (pair != null)
                        {
                            if (!batch.CleanWindow())
                            {
                                waiting = false;
                                done = true;
                                log("Pair A/B invalid: Turbo Batch not exercised cleanly in the OFF window." + batch.Evidence());
                                return;
                            }
                            pair.Request();
                            log(string.Format(CultureInfo.InvariantCulture,
                                "Pair A/B OFF complete: frames={0}-{1}; TPS={2:F6}; reload the same save.{3}",
                                First, Last, rate, batch.Evidence()));
                            return;
                        }
                        Marshal.WriteInt32(state, Requested, 1);
                        log(string.Format(CultureInfo.InvariantCulture, "v0.2 A/B Compat complete: frames={0}-{1}; TPS={2:F6}; reload the same save.",
                            First, Last, rate));
                    }
                    else
                    {
                        if (pair != null)
                        {
                            int[] count = pair.Counters();
                            bool covered = batch.CleanWindow() && pair.Armed && count[0] > pairStart[0] && count[1] > pairStart[1] &&
                                count[2] > 0 && count[3] > 0 && count[4] > 0;
                            log(string.Format(CultureInfo.InvariantCulture,
                                "Pair A/B {0}: frames={1}-{2}; OFF={3:F6}; ON={4:F6}; delta={5:F6} TPS; spread={6:F6} TPS;" +
                                " pair_sweeps={7}; pair_cleanups={8}; pair_births={9}; pair_removals={10}; pair_peak={11};" +
                                " births_world={12}; removals_world={13}.{14}",
                                covered ? "complete" : "invalid, insufficient coverage", First, Last, compatRate, rate,
                                rate - compatRate, Math.Max(compatSpread, max - min),
                                count[0] - pairStart[0], count[1] - pairStart[1], count[2] - pairStart[2],
                                count[3] - pairStart[3], count[4], count[2], count[3], batch.Evidence()));
                            done = true;
                            return;
                        }
                        int bypasses = unchecked(Marshal.ReadInt32(state, Bypasses) - startBypasses);
                        int canaries = unchecked(Marshal.ReadInt32(state, CanaryChecks) - startCanaries);
                        log(string.Format(CultureInfo.InvariantCulture,
                            "v0.2 A/B {0}: frames={1}-{2}; Compat={3:F6}; Turbo={4:F6}; delta={5:F6} TPS; bypasses={6}; canaries={7}; seeds={8}; updates={9}; spread={10:F6} TPS.",
                            bypasses != 0 && canaries != 0 && Marshal.ReadInt32(state, Observing) == 1 ? "complete" : "invalid, insufficient coverage",
                            First, Last, compatRate, rate, rate - compatRate, bypasses, canaries,
                            table.Seeds - startSeeds, table.Inserts + table.Unlinks - startUpdates,
                            Math.Max(compatSpread, max - min)));
                        done = true;
                        Marshal.WriteInt32(state, Requested, 0);
                    }
                    return;
                }
                log(string.Format(CultureInfo.InvariantCulture, "v0.2 {0}: frames={1}-{2}; TPS={3:F6}; authoritative=Compat.",
                    shadow ? "Turbo Shadow" : "Compat measure", First, Last, rate));
                done = true;
                if (shadow && Marshal.ReadInt32(state, Observing) != 0) Stop("window complete");
                return;
            }
            done = true;
            if (pair != null)
            {
                pair.Cancel();
                log("Pair A/B invalid: missed fixed logic-frame window.");
            }
            else if (paired || (shadow && Marshal.ReadInt32(state, Observing) != 0)) Stop("invalid logic window");
            else log("v0.2 invalid logic window.");
        }
    }

    static void EmitTurboGuard(Asm a, uint state, uint tid, string skip)
    {
        a.E(0x83, 0x3D); a.D(state); a.E(1);
        a.J(0x75, skip);
        a.E(0x64, 0x81, 0x3D); a.D(0x24); a.D(tid);
        a.J(0x74, "owner");
        a.E(0xC7, 0x05); a.D(state + TurboTrial.Foreign); a.D(1);
        a.E(0xC7, 0x05); a.D(state); a.D(0);
        a.J(0xEB, skip);
        a.L("owner");
    }

    // A native callback is outside the game's ABI. Preserve registers, flags, LastError and FP/SIMD.
    static void EmitTurboCallback(Asm a, uint callback, int kind, Action emitArguments)
    {
        a.E(0x60, 0x8B, 0xEC, 0x81, 0xEC); a.D(544);
        a.E(0x83, 0xE4, 0xF0, 0x0F, 0xAE, 0x04, 0x24, 0x64, 0xFF, 0x35); a.D(0x34);
        emitArguments();
        a.E(0x6A, (byte)kind, 0xB8); a.D(callback);
        a.E(0xFF, 0xD0, 0x64, 0x8F, 0x05); a.D(0x34);
        a.E(0x0F, 0xAE, 0x0C, 0x24, 0x8B, 0xE5, 0x61);
    }

    static byte[] BuildCompatProfileThunk(uint code, uint state, uint tid, uint callback, int path)
    {
        var a = new Asm(code);
        a.E(0x9C);
        EmitTurboGuard(a, state, tid, "done");
        EmitTurboCallback(a, callback, path, () => a.E(0x51, 0x50, 0x6A, 0));
        a.L("done");
        a.E(0x9D, 0xC3);
        return a.Done(GridProfileThunkSize);
    }

    static byte[] BuildTurboQueryProbe(uint code, uint state, uint tid, uint callback, uint scope,
        uint memo, uint resume, uint miss, uint caller = GridMemoPolygonCaller, int sampleMask = 65535)
    {
        var a = new Asm(code);
        a.E(0x9C);
        a.E(0x81, 0x7C, 0x24, 0x4C); a.D(caller);
        a.J(0x75, "original");
        EmitTurboGuard(a, state, tid, "original");
        a.E(0xFF, 0x05); a.D(state + TurboTrial.Sampling);
        a.E(0xF7, 0x05); a.D(state + TurboTrial.Sampling); a.D((uint)sampleMask);
        a.J(0x75, "original");
        a.E(0x52, 0x64, 0x8B, 0x15); a.D(0x24);
        a.E(0x3B, 0x15); a.D(scope + GridScopeOwner);
        a.J(0x75, "reject");
        EmitMemoGuard(a, scope, memo, "reject");
        a.E(0x5A);
        EmitTurboCallback(a, callback, TurboQuery, () =>
            a.E(0x8B, 0x95, 0x80, 0, 0, 0, 0xFF, 0x72, 4, 0xFF, 0x70, 12,
                0x8D, 0x50, 12, 0x52));
        a.J(0xEB, "original");
        a.L("reject");
        a.E(0x5A);
        a.L("original");
        a.E(0x9D, 0x8B, 0x40, 12, 0x85, 0xC0);
        a.J(0x74, "miss");
        a.Rel(0xE9, resume);
        a.L("miss");
        a.Rel(0xE9, miss);
        return a.Done(0x180);
    }

    static byte[] BuildTurboWriterProbe(uint code, uint state, uint tid, uint callback, uint address,
        uint resume, bool paired = false)
    {
        var a = new Asm(code);
        a.E(0x9C);
        bool boundary = paired && (address == 0x6B4BE6 || address == 0x623CB1);
        if (boundary)
        {
            a.E(0x83, 0x3D); a.D(state + TurboTrial.Requested); a.E(1);
            a.J(0x75, "armedOnly");
            a.E(0x64, 0x81, 0x3D); a.D(0x24); a.D(tid);
            a.J(0x74, "call");
            a.L("armedOnly");
        }
        EmitTurboGuard(a, state, tid, "resume");
        a.L("call");
        int kind = address == 0x6A78C4 ? TurboInsert :
            address == 0x698226 || address == 0x69831C ? TurboUnlink :
            address == 0x68A580 ? TurboDrop :
            address == 0x6B4BE6 ? TurboTeardown :
            address == 0x623CB1 ? TurboInitialize : TurboReset;
        EmitTurboCallback(a, callback, kind, () => {
            a.E(0x6A, 0);
            if (kind == TurboInsert) a.E(0x50, 0x8D, 0x54, 0x97, 12, 0x52);
            else if (kind == TurboUnlink) a.E(0x52, 0x6A, 0);
            else if (kind == TurboDrop) a.E(0x6A, 0, 0x8D, 0x50, 12, 0x52);
            else a.E(0x6A, 0, 0x6A, 0);
        });
        a.L("resume");
        a.E(0x9D);
        a.Rel(0xE9, resume);
        return a.Done(0x100);
    }

    static bool IsTurboWriter(uint address)
    {
        return address == 0x6A78C4 || address == 0x698226 || address == 0x69831C ||
            address == 0x68A580 || address == 0x6ADA80 || address == 0x623CB1 || address == 0x6B4BE6 ||
            address == 0x6B4F73 ||
            address == 0x4035F9 || address == 0x628D7F;
    }

    static byte[] BuildTurboNativeProbe(uint code, uint state, uint tid, uint callback, uint directory,
        uint scope, uint memo, uint resume, uint hit, uint miss, uint caller = GridMemoPolygonCaller,
        uint sampleMask = 65535)
    {
        var a = new Asm(code);
        Action<int> inc = off => { a.E(0xFF, 0x05); a.D(state + (uint)off); };
        Action sample = () => { a.E(0xF7, 0x05); a.D(state + TurboTrial.Sampling); a.D(sampleMask); };
        a.E(0x9C);
        a.E(0x81, 0x7C, 0x24, 0x4C); a.D(caller);
        a.J(0x75, "original");
        EmitTurboGuard(a, state, tid, "original");
        a.E(0x60, 0x8B, 0xF8, 0x64, 0x8B, 0x15); a.D(0x24);
        a.E(0x3B, 0x15); a.D(scope + GridScopeOwner);
        a.J(0x75, "fallback");
        EmitMemoGuard(a, scope, memo, "fallback");
        a.E(0x83, 0x3D); a.D(memo + GridRepeatArmed); a.E(1);
        a.J(0x75, "fallback");
        a.E(0x83, 0x7F, 12, 0);
        a.J(0x74, "fallback");
        inc(TurboTrial.Sampling);
        a.E(0x8D, 0x4F, 12, 0x8B, 0xC1, 0xC1, 0xE8, 2, 0x69, 0xC0); a.D(TurboHash);
        a.E(0xC1, 0xE8, 24, 0x8B, 0x14, 0x85); a.D(directory);
        a.E(0x3B, 0xD1);
        a.J(0x74, "known");
        a.E(0x85, 0xD2);
        a.J(0x75, "fallback");
        sample();
        a.J(0x75, "fallback");
        // Restore the original saved stack shape before invoking the uncommon seed path.
        a.E(0x61);
        EmitTurboCallback(a, callback, TurboQuery, () =>
            a.E(0x6A, 0, 0xFF, 0x70, 12, 0x8D, 0x50, 12, 0x52));
        a.J(0xEB, "original");

        a.L("known");
        a.E(0xC1, 0xE0, 15, 0x8D, 0x98); a.D(directory + TurboDirectoryBytes);
        a.E(0x8B, 0x8C, 0x24, 0x80, 0, 0, 0, 0x8B, 0x49, 4, 0x69, 0xC1); a.D(TurboHash);
        a.E(0xC1, 0xE8, 20, 0xC1, 0xE0, 3, 0xBA); a.D(TurboProbeLimit);
        a.L("probe");
        a.E(0x83, 0x7C, 0x03, 4, 1);
        a.J(0x72, "absent");
        a.J(0x75, "advance");
        a.E(0x39, 0x0C, 0x03);
        a.J(0x74, "present");
        a.L("advance");
        a.E(0x83, 0xC0, 8, 0x25); a.D(TurboBucketBytes - 8);
        a.E(0x4A);
        a.J(0x75, "probe");
        a.J(0xEB, "fallback");
        a.L("present");
        a.E(0xBD); a.D(1);
        a.J(0xEB, "candidate");
        a.L("absent");
        a.E(0x31, 0xED);
        a.L("candidate");
        sample();
        a.J(0x75, "commit");
        a.E(0x8B, 0x47, 12, 0x85, 0xC0);
        a.J(0x74, "verifiedMiss");
        EmitGridGapWalk(a, GridStrideGapSteps, GridStrideMaxGap, "verifiedHit", "verifiedMiss");
        a.L("verifiedHit");
        a.E(0x85, 0xED);
        a.J(0x74, "mismatch");
        a.J(0xEB, "consistent");
        a.L("verifiedMiss");
        a.E(0x85, 0xED);
        a.J(0x75, "mismatch");
        a.L("consistent");
        inc(TurboTrial.CanaryChecks);
        // A counted bypass never also performs the incumbent traversal.
        a.J(0xEB, "fallback");
        a.L("mismatch");
        a.E(0xC7, 0x05); a.D(state + TurboTrial.Mismatch); a.D(1);
        a.E(0xC7, 0x05); a.D(state); a.D(0);
        a.L("fallback");
        a.E(0x61);
        a.L("original");
        a.E(0x9D, 0x8B, 0x40, 12, 0x85, 0xC0);
        a.J(0x74, "originalMiss");
        a.Rel(0xE9, resume);
        a.L("originalMiss");
        a.Rel(0xE9, miss);

        a.L("commit");
        a.E(0x83, 0x3D); a.D(state); a.E(1);
        a.J(0x75, "fallback");
        inc(TurboTrial.Bypasses);
        a.E(0x85, 0xED);
        a.J(0x74, "commitMiss");
        a.E(0x61, 0x9D, 0x8B, 0x40, 12, 0x8B, 0x54, 0x24, 0x5C, 0x8B, 0x4A, 4);
        a.Rel(0xE9, hit);
        a.L("commitMiss");
        a.E(0x61, 0x9D, 0x31, 0xC0, 0x8B, 0x54, 0x24, 0x5C, 0x8B, 0x4A, 4);
        a.Rel(0xE9, miss);
        return a.Done(0x400);
    }
}
#endif
