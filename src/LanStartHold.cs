#if RA3_LAN_HOLD || RA3_LAN_AUTO
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;

static partial class Program
{
    sealed class LanHoldProfile
    {
        public readonly uint Lobby, Vtable, Dispatcher, Sender, SendCall, Send, WorldCall, World, SessionRoot;
        public readonly uint CountdownStart, CountdownTick, CountdownComplete, CountdownVtable, CountdownHandler;
        public LanHoldProfile(uint lobby, uint vtable, uint dispatcher,
            uint sender, uint sendCall, uint send, uint worldCall, uint world, uint sessionRoot,
            uint countdownStart, uint countdownTick, uint countdownComplete, uint countdownVtable, uint countdownHandler)
        {
            Lobby = lobby; Vtable = vtable; Dispatcher = dispatcher;
            Sender = sender; SendCall = sendCall; Send = send;
            WorldCall = worldCall; World = world; SessionRoot = sessionRoot;
            CountdownStart = countdownStart; CountdownTick = countdownTick; CountdownComplete = countdownComplete;
            CountdownVtable = countdownVtable; CountdownHandler = countdownHandler;
        }
        public static readonly LanHoldProfile Steam = new LanHoldProfile(0xCE8C10, 0xC1D140,
            0x67D320, 0x6973F0, 0x697472, 0x672340, 0x533F32, 0x662D70, 0xCE8C04,
            0xABF5E0, 0xABF580, 0xABF59A, 0xC853F4, 0xABF640);
        public static readonly LanHoldProfile Trainer = new LanHoldProfile(0xCE3A80, 0xC15DE0,
            0x63E5E0, 0x658630, 0x6586B2, 0x633340, 0x4F2622, 0x623E40, 0xCE3A74,
            0xB2A5B0, 0xB2A550, 0xB2A56A, 0xC8AF94, 0xB2A610);
        public static LanHoldProfile Select(string hash)
        {
#if RA3_V03_RELEASE
            var profile = SelectReleaseProfile(hash);
            return profile == ReleaseProfiles.Steam ? Steam : profile == ReleaseProfiles.Trainer ? Trainer : null;
#else
            switch (hash)
            {
                case SteamReplayImageHash: return Steam;
                case "BBB20686222678209DD16F11FBD8F2025072FE3F2D851EECEFD83639C5AEC0FD":
                case "FE4723E235DB63CC7021C3743C793C8569716B000E0465A69B9E12162C9811B3": return Trainer;
                default: return null;
            }
#endif
        }
        public Dictionary<uint, byte[]> Plan(byte[] image, Func<uint, int, byte[]> live)
        {
            var hooks = new Dictionary<uint, byte[]> {
                { Dispatcher, new byte[] { 0x8b, 0x0d }.Concat(BitConverter.GetBytes(Lobby)).ToArray() },
                { CountdownTick, ReleaseHex("568BF1578D7E1C") },
                { CountdownStart, ReleaseHex("568BF18B4E08") },
                { SendCall, ReleaseRel(SendCall, Send, 0xe8, 5) },
                { WorldCall, ReleaseRel(WorldCall, World, 0xe8, 5) }
            };
            var anchors = new Dictionary<uint, byte[]>(hooks) {
                { Dispatcher + 6, ReleaseHex("85C9745F8B018B90D8000000") },
                { Dispatcher + 0x2d, new byte[] { 0x83, 0x7c, 0x24, 0x04, 0x01, 0x8b, 0x0d }
                    .Concat(BitConverter.GetBytes(Lobby)).Concat(ReleaseHex("8B0175088B505C6A00FFD2C3")).ToArray() },
                { CountdownHandler, ReleaseHex("8B4424043D252D2C22568BF174103DF695A2E57544")
                    .Concat(ReleaseRel(CountdownHandler + 0x15, CountdownStart, 0xe8, 5)).ToArray() },
                { CountdownVtable, BitConverter.GetBytes(CountdownHandler) },
                { CountdownStart + 6, ReleaseHex(this == Steam ? "E8A5C6BAFF84C0744B" : "E8E527B0FF84C0744B") },
                { CountdownStart + 0x22, ReleaseHex("83C61C8BCEC6400801E8402A000084C07526") },
                { CountdownComplete - 8, ReleaseHex("8B462483F804750D6A01")
                    .Concat(ReleaseRel(CountdownComplete + 2, Dispatcher, 0xe8, 5)).ToArray() },
                { Vtable + 0x5c, BitConverter.GetBytes(Sender) },
                { Sender, ReleaseHex("81ECD8010000568BF1807E5900") },
                { SendCall - 7, ReleaseHex("8D4C2410518BCE") },
                { World, ReleaseHex("83EC108B0D") },
            };
            foreach (var anchor in anchors)
                if (!ReleaseSlice(image, anchor.Key, anchor.Value.Length).SequenceEqual(anchor.Value) ||
                    (live != null && !live(anchor.Key, anchor.Value.Length).SequenceEqual(anchor.Value)))
                    throw new InvalidDataException("LAN anchor mismatch at " + anchor.Key.ToString("X8"));
            return hooks;
        }
    }

    sealed class LanHoldAttempt
    {
        public Guid Id { get; private set; }
        byte[] snapshot;
        long deadline;
        public bool Pending { get { return snapshot != null; } }
        public void Clear() { snapshot = null; }

        public bool Begin(Guid id, byte[] current, long limit)
        {
            if (Pending || current == null || id == Guid.Empty) return false;
            Id = id;
            snapshot = (byte[])current.Clone();
            deadline = limit;
            return true;
        }

        public string Check(byte[] current, long now, bool kill, Guid id, string action)
        {
            if (!Pending) return null;
            string result = kill ? "killed" : now >= deadline ? "expired" :
                current == null || !snapshot.SequenceEqual(current) ? "lobby-changed" :
                id != Id ? null : action == "cancel" ? "cancelled" :
                action == "release" ? "release" : null;
            if (result != null) snapshot = null;
            return result;
        }
    }

    sealed class LanHoldRuntime
    {
        public const string Enable = "RA3LanStart.enable", Kill = "RA3LanStart.kill";
        public const string LogFile = "RA3LanStart.log", CommandFile = "RA3LanStart.command";
        internal const int Dispatcher = 0, CountdownTick = 1, Send = 2, World = 3, CountdownStart = 4;
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        internal delegate int Observe(int kind, uint self, uint argument);
        [UnmanagedFunctionPointer(CallingConvention.ThisCall)]
        internal delegate void StartCountdown(IntPtr self);

        readonly string dir;
        readonly LanHoldProfile profile;
        readonly LanHoldAttempt pending = new LanHoldAttempt();
        readonly Observe observe;
        readonly StartCountdown start;
        readonly bool enabled;
        uint owner, heldUi;
        long nextPoll;
        bool disabled;
        Guid lastRelease;
        long countdownWitnessDeadline;
        static LanHoldRuntime keepAlive;

        LanHoldRuntime(string dir, LanHoldProfile profile, uint startBridge, bool enabled)
        {
            this.dir = dir;
            this.profile = profile;
            this.enabled = enabled;
            observe = OnEvent;
            if (enabled)
                start = (StartCountdown)Marshal.GetDelegateForFunctionPointer(Ra3Address(startBridge), typeof(StartCountdown));
        }

        static void Log(string dir, string line)
        {
            try { File.AppendAllText(Path.Combine(dir, LogFile), line + "\r\n"); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        void Log(string line) { Log(dir, line); }
        bool Killed { get { return File.Exists(Path.Combine(dir, Kill)); } }
        static uint Word(byte[] bytes, int offset) { return BitConverter.ToUInt32(bytes, offset); }
        static byte[] Memory(uint address, int length)
        {
            if (address < 0x10000 || address > uint.MaxValue - length) throw new InvalidDataException("LAN pointer range.");
            return Read(GetCurrentProcess(), address, length);
        }

        byte[] Snapshot(uint lobby)
        {
            // Compare on the host only. Do not retain or dereference stale pointers.
            if (lobby == 0 || Word(Memory(profile.Lobby, 4), 0) != lobby) return null;
            var ownerBytes = Memory(lobby, 0x60);
            uint session = Word(ownerBytes, 0x5c);
            if (Word(ownerBytes, 0) != profile.Vtable || session == 0) return null;
            var header = Memory(session, 0x58);
            if (header[0x2c] == 0 || header[0x2d] != 0) return null;
            using (var buffer = new MemoryStream())
            using (var output = new BinaryWriter(buffer))
            {
                output.Write(lobby);
                output.Write(session);
                output.Write(header, 0, 0x58);
                CopyString(output, Word(header, 0x34), 1);
                for (int slot = 0; slot < 6; ++slot)
                {
                    uint address = Word(header, 4 + slot * 4);
                    if (address == 0) continue;
                    var row = Memory(address, 0x48);
                    output.Write(row, 0, row.Length);
                    CopyString(output, Word(row, 0x30), 2);
                    CopyString(output, Word(row, 0x34), 1);
                }
                return buffer.ToArray();
            }
        }

        byte[] CountdownSnapshot(uint ui)
        {
            var view = Memory(ui, 0x28);
            uint lobby = Word(Memory(profile.Lobby, 4), 0);
            if (lobby == 0 || Word(view, 0) != profile.CountdownVtable ||
                Word(view, 8) != Word(Memory(lobby + 0x5c, 4), 0) || Word(view, 0x24) > 1)
                return null;
            return Snapshot(lobby);
        }

        internal static bool BlocksCompletion(uint mode, bool killed, bool pending, Guid released)
        {
            return mode == 1 && released == Guid.Empty && (!killed || pending);
        }

        static void CopyString(BinaryWriter output, uint pointer, int unit)
        {
            if (pointer == 0) { output.Write(0); return; }
            if (pointer < 0x10004) throw new InvalidDataException("LAN string pointer.");
            int length = BitConverter.ToUInt16(Memory(pointer - 4, 2), 0);
            if (length > 512) throw new InvalidDataException("LAN string length.");
            output.Write(length);
            // Compare the stored string content as well as its pointer.
            if (length != 0) output.Write(Memory(pointer, length * unit));
        }

        void ReadCommand(out Guid id, out string action)
        {
            id = Guid.Empty;
            action = null;
            string path = Path.Combine(dir, CommandFile);
            if (!File.Exists(path)) return;
            using (var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
            {
                if (input.Length > 80) return;
                using (var reader = new StreamReader(input))
                {
                    string[] words = reader.ReadToEnd().Trim().Split(' ');
                    if (words.Length == 2 && Guid.TryParseExact(words[1], "N", out id)) action = words[0];
                }
            }
        }

        int OnEvent(int kind, uint self, uint argument)
        {
            if (kind == World)
            {
                try
                {
                    if (Word(Memory(profile.SessionRoot, 4), 0) != 0)
                        Log("WORLD compat " + lastRelease.ToString("N"));
                    lastRelease = Guid.Empty;
                    countdownWitnessDeadline = 0;
                }
                catch (Exception) { }
                return 0;
            }
            if (!enabled) return 0;
            uint tid = GetCurrentThreadId();
            if (owner != 0 && tid != owner) return kind == CountdownStart || (kind == Dispatcher && argument == 1) ? 1 : 0;
            try
            {
                if (kind == Dispatcher)
                {
                    if (!BlocksCompletion(argument, Killed, pending.Pending, lastRelease)) return 0;
                    Log("BLOCKED unapproved-native-completion");
                    return 1;
                }
                if (disabled) return kind == CountdownStart && !Killed ? 1 : 0;
                if (kind == Send)
                {
                    if (countdownWitnessDeadline != 0)
                    {
                        Log("RELEASED " + lastRelease.ToString("N"));
                        countdownWitnessDeadline = 0;
                    }
                    return 0;
                }
                if (kind == CountdownStart)
                {
                    if (Killed && !pending.Pending) return 0;
                    if (lastRelease != Guid.Empty) return 1;
                    if (pending.Pending)
                    {
                        Log("DUPLICATE " + pending.Id.ToString("N"));
                        return 1;
                    }
                    byte[] snapshot = CountdownSnapshot(self);
                    Guid id = Guid.NewGuid();
                    long now = Stopwatch.GetTimestamp();
                    if (!pending.Begin(id, snapshot, now + 90 * Stopwatch.Frequency))
                    {
                        Log("BLOCKED no-admissible-lan-countdown");
                        return 1;
                    }
                    owner = tid;
                    heldUi = self;
                    nextPoll = now;
                    Log("HELD " + id.ToString("N"));
                    return 1;
                }
                if (kind != CountdownTick) return 0;
                long tick = Stopwatch.GetTimestamp();
                if (countdownWitnessDeadline != 0 && tick >= countdownWitnessDeadline)
                {
                    Log("NO_SEND " + lastRelease.ToString("N"));
                    lastRelease = Guid.Empty;
                    countdownWitnessDeadline = 0;
                }
                if (!pending.Pending) return 0;
                if (tick < nextPoll) return 0;
                nextPoll = tick + Stopwatch.Frequency / 10;
                Guid attempt = pending.Id, decision;
                string action;
                ReadCommand(out decision, out action);
                bool killed = Killed;
                string result = pending.Check(killed || self != heldUi ? null : CountdownSnapshot(self),
                    tick, killed, decision, action);
                if (result == null) return 0;
                heldUi = 0;
                if (result != "release")
                {
                    Log("CANCELLED " + attempt.ToString("N") + " " + result);
                    return 0;
                }
                lastRelease = attempt;
                countdownWitnessDeadline = tick + 30 * Stopwatch.Frequency;
                Log("COUNTDOWN_REQUESTED " + attempt.ToString("N"));
                start(Ra3Address(self));
            }
            catch (Exception e)
            {
                bool blocked = kind == CountdownStart || (kind == Dispatcher && argument == 1);
                if (pending.Pending)
                {
                    pending.Clear();
                    Log("CANCELLED " + pending.Id.ToString("N") + " read-error");
                }
                lastRelease = Guid.Empty;
                heldUi = 0;
                countdownWitnessDeadline = 0;
                disabled = true;
                Log("FUSED " + e.GetType().Name);
                return blocked ? 1 : 0;
            }
            return 0;
        }

        internal static byte[] StartBridge(uint at, uint site, byte[] stolen)
        {
            var a = new Asm(at);
            a.E(stolen);
            a.Rel(0xe9, site + (uint)stolen.Length);
            return a.Done(0x40);
        }

        internal static byte[] Stub(uint at, uint site, byte[] stolen, uint callback,
            int kind, uint target = 0)
        {
            var a = new Asm(at);
            // Preserve machine state across the managed callback; EBP holds the pushad frame.
            a.E(0x9c, 0x60, 0xfc, 0x8b, 0xec, 0x81, 0xec); a.D(0x210);
            a.E(0x83, 0xe4, 0xf0, 0x0f, 0xae, 0x04, 0x24);
            if (kind == CountdownStart || kind == CountdownTick) a.E(0x6a, 0);
            else a.E(0xff, 0x75, target != 0 ? (byte)0x24 : (byte)0x28);
            a.E(0xff, 0x75, 0x18, 0x6a, (byte)kind);
            a.E(0xb8); a.D(callback); a.E(0xff, 0xd0, 0x0f, 0xae, 0x0c, 0x24, 0x8b, 0xe5);
            if (kind == Dispatcher || kind == CountdownStart)
            {
                a.E(0x85, 0xc0); a.J(0x74, "stock");
                a.E(0x61, 0x9d, 0xc3);
                a.L("stock");
            }
            a.E(0x61, 0x9d);
            if (target != 0)
            {
                // The call-site jump did not push the native return address.
                a.E(0x68); a.D(site + 5);
                a.Rel(0xe9, target);
            }
            else
            {
                a.E(stolen);
                a.Rel(0xe9, site + (uint)stolen.Length);
            }
            return a.Done(0x80);
        }

        public static int Install(string dir, ProcessModule module)
        {
            try
            {
                if (IntPtr.Size != 4 || module.BaseAddress.ToInt64() != ImageBase ||
                    !Path.GetFileName(module.FileName).Equals("RA3_1.12.game", StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Unsupported LAN image.");
                byte[] file = File.ReadAllBytes(module.FileName);
                var profile = LanHoldProfile.Select(ReleaseHash(file));
                if (profile == null) throw new InvalidDataException("Unknown LAN image.");
                bool enabled = File.Exists(Path.Combine(dir, Enable)) && !File.Exists(Path.Combine(dir, Kill));
                bool witness = File.Exists(Path.Combine(dir, "RA3LanStart.observe"));
                if (!enabled && !witness) return 0;
                if (!IsProcessorFeaturePresent(PfXmmi64InstructionsAvailable))
                    throw new InvalidOperationException("SSE2 is unavailable.");
                var originals = profile.Plan(MapImage(file), (at, len) => Memory(at, len));
                if (!enabled)
                    originals = originals.Where(x => x.Key == profile.WorldCall).ToDictionary(x => x.Key, x => x.Value);
                var code = VirtualAlloc(IntPtr.Zero, (UIntPtr)0x1000, MEM_COMMIT | MEM_RESERVE, 4);
                if (code == IntPtr.Zero) throw new InvalidOperationException("LAN stub allocation failed.");
                uint va = unchecked((uint)code.ToInt32()), bridge = va + 0x300;
                if (enabled)
                    EmitLan(bridge, StartBridge(bridge, profile.CountdownStart, originals[profile.CountdownStart]));
                var runtime = new LanHoldRuntime(dir, profile, bridge, enabled);
                uint callback = unchecked((uint)Marshal.GetFunctionPointerForDelegate(runtime.observe).ToInt32());
                var replacements = new Dictionary<uint, byte[]>();
                uint[] sites = { profile.Dispatcher, profile.CountdownTick, profile.SendCall, profile.WorldCall, profile.CountdownStart };
                for (int i = 0; i < sites.Length; ++i)
                {
                    byte[] stolen;
                    if (!originals.TryGetValue(sites[i], out stolen)) continue;
                    uint stub = va + (uint)i * 0x80;
                    uint target = i == Send ? profile.Send : i == World ? profile.World : 0;
                    EmitLan(stub, Stub(stub, sites[i], stolen, callback, i, target));
                    replacements.Add(sites[i], ReleaseRel(sites[i], stub, 0xe9, stolen.Length));
                }
                uint old;
                if (!VirtualProtect(code, (UIntPtr)0x1000, 0x20, out old))
                    throw new InvalidOperationException("LAN stub protection failed.");
                keepAlive = runtime;
                WriteReleaseTransaction(originals, replacements, (at, bytes) => Write(IntPtr.Zero, at, bytes),
                    () => FlushCode(IntPtr.Zero));
                Log(dir, enabled ? "READY HOLD; automatic Turbo unavailable" : "READY OBSERVE; stock start");
                GC.KeepAlive(keepAlive);
                return 1;
            }
            catch (Exception e) { Log(dir, "DISARMED " + e.Message); return 0; }
        }

        static void EmitLan(uint at, byte[] bytes) { Marshal.Copy(bytes, 0, Ra3Address(at), bytes.Length); }
    }

    static int RunLanStartHold(string dir, ProcessModule module) { return LanHoldRuntime.Install(dir, module); }
}
#endif
