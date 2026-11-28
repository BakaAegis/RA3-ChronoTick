#if RA3_LAN_AUTO
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

static partial class Program
{
    sealed class LanAutoRuntime
    {
        public const string Config = "RA3LanAuto.config", LogFile = "RA3LanAuto.log";
#if RA3_LAN_AUTO_TRIAL
        const string Drop = "RA3LanAuto.drop-committed";
        bool loggedDrop;
#endif
        const int ControlPort = 38124;
        readonly string dir;
        readonly LanHoldProfile hold;
        readonly LanNativeAdmissionProfile native;
        readonly TurboPairArena pair;
        readonly TurboBatchPhase batch;
        readonly uint arm, owner = GetCurrentThreadId();
        readonly LanHoldRuntime.Observe callback;
        readonly LanHoldRuntime.StartCountdown resumeCountdown;
        readonly IPAddress local, peer;
        readonly uint localIp, peerIp;
        readonly byte[] content, contract, key;
        readonly LanWorldAdmission world = new LanWorldAdmission();

        LanNativeRoom room, approved, sent, admitted;
        Guid lifetime, request;
        LanControlSocket socket;
        LanControlRound round;
        long nextPump, bindDeadline, prepareDeadline, requestDeadline;
        uint heldUi;
        bool quarantined, completed, irrevocable, restartRequired;
        string lastHostWait, lastGuestWait;
        LanAdmission approvedMode, sentMode, admittedMode;
        static LanAutoRuntime keepAlive;

        LanAutoRuntime(string dir, LanHoldProfile hold, LanNativeAdmissionProfile native, TurboPairArena pair,
            TurboBatchPhase batch, uint arm, uint bridge, string hash)
        {
            this.dir = dir; this.hold = hold; this.native = native; this.pair = pair; this.batch = batch; this.arm = arm;
            var config = File.ReadAllLines(Path.Combine(dir, Config));
            if (config.Length != 3 || !IPAddress.TryParse(config[0], out local) ||
                !IPAddress.TryParse(config[1], out peer) || local.Equals(peer) ||
                config[2].Length != 64 || !config[2].All(Uri.IsHexDigit))
                throw new InvalidDataException("Invalid LAN control configuration.");
            localIp = LanNativeRoom.IPv4(local); peerIp = LanNativeRoom.IPv4(peer);
            if (localIp == 0 || peerIp == 0 || localIp >= 0xe0000000 || peerIp >= 0xe0000000)
                throw new InvalidDataException("Invalid LAN control unicast addresses.");
            key = ReleaseHex(config[2]);
            try
            {
                var arguments = Environment.GetCommandLineArgs();
#if RA3_V03_RELEASE
                string root = Path.GetDirectoryName(Path.GetDirectoryName(Process.GetCurrentProcess().MainModule.FileName));
                content = LanContent.StockFingerprint(arguments, root, Environment.CurrentDirectory);
#else
                content = LanContent.StockFingerprint(arguments, Environment.CurrentDirectory);
#endif
                using (var sha = SHA256.Create())
                using (var dll = File.OpenRead(typeof(Program).Assembly.Location))
                {
                    byte[] code = sha.ComputeHash(dll);
                    // No Turbo agreement between different native simulation profiles.
                    byte profile = native == LanNativeAdmissionProfile.Steam ? (byte)1 : (byte)2;
#if RA3_V03_RELEASE
                    if (hash == ReleaseProfiles.EaLaaHash) profile = 3;
#endif
                    contract = sha.ComputeHash(code.Concat(new[] { profile }).ToArray());
                }
            }
            catch (Exception e) { Log("CONTENT_UNAVAILABLE " + e.GetType().Name); }
            callback = OnEvent;
            resumeCountdown = (LanHoldRuntime.StartCountdown)Marshal.GetDelegateForFunctionPointer(
                Ra3Address(bridge), typeof(LanHoldRuntime.StartCountdown));
        }

        internal void Ready()
        {
            Log("READY AUTO pid=" + Process.GetCurrentProcess().Id + " content=" + (contract == null ? "unsupported" : "stock"));
        }

        void Log(string line)
        {
            try { File.AppendAllText(Path.Combine(dir, LogFile), line + "\r\n"); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        static byte[] ReadLan(uint address, int length)
        {
            if (address < 0x10000 || address > uint.MaxValue - length)
                throw new InvalidDataException("Native LAN address out of range.");
            var bytes = new byte[length];
            UIntPtr done;
            if (!ReadProcessMemory(GetCurrentProcess(), Ra3Address(address), bytes, (UIntPtr)length, out done) ||
                done.ToUInt32() != length)
                throw new InvalidDataException("Native LAN address unreadable.");
            return bytes;
        }

        string RuntimeIssue()
        {
            if (batch == null || pair == null) return "TurboUnavailable";
            if (Marshal.ReadInt32(Ra3Address(arm)) != 1) return "ReleaseDisarmed";
            if (File.Exists(Path.Combine(dir, ReleaseKill)) || File.Exists(Path.Combine(dir, TurboPairArena.Kill)) ||
                File.Exists(Path.Combine(dir, "RA3TurboBatch.kill"))) return "KillSwitch";
            return null;
        }
        bool Healthy() { return RuntimeIssue() == null; }

        void ClearRound()
        {
            if (socket != null) socket.Dispose();
            socket = null;
            round = null;
        }

        void Retire()
        {
            // A pending native start has no side-channel nonce. Do not admit a
            // delayed datagram after rejoin if this process acknowledged Commit.
            restartRequired |= !completed && (irrevocable || (round != null && round.Irrevocable));
            ClearRound();
            world.Retire(lifetime);
            room = approved = sent = admitted = null;
            lifetime = request = Guid.Empty;
            heldUi = 0;
            nextPump = 0;
            lastHostWait = lastGuestWait = null;
            quarantined = completed = irrevocable = false;
#if RA3_LAN_AUTO_TRIAL
            loggedDrop = false;
#endif
            approvedMode = sentMode = admittedMode = LanAdmission.Block;
        }

        LanNativeRoom Current(uint lobby = 0)
        {
            var view = LanNativeRoom.Capture(hold, native, ReadLan, lobby, localIp, peerIp, content, contract,
                verifiedStockArchives: content != null && contract != null);
            if (room != null && !room.SameLifetime(view))
            {
                if (!quarantined && (irrevocable || (round != null && round.Irrevocable)))
                {
                    quarantined = true;
                    ClearRound();
                    Log("BLOCK room-identity-changed " + request.ToString("N"));
                }
                // Do not reinterpret a vanished or changed room as Compat. A
                // verified native close/unlink callback retires this generation.
                return null;
            }
            if (view != null && room == null)
            {
                lifetime = Guid.NewGuid();
                room = view;
            }
            return view;
        }

        static bool SameBinding(LanNativeRoom before, LanNativeRoom now)
        {
            return before != null && before.SameLifetime(now) && before.Self == now.Self && before.Binding != null &&
                now.Binding != null && now.Binding.Matches(before.Binding.Digest);
        }

        void Attach(LanNativeRoom view, bool asHost)
        {
            ClearRound();
            var listen = view.UsesAlternateAddress ? peer : local;
            var remote = view.UsesAlternateAddress ? local : peer;
            socket = new LanControlSocket(view.Self, new IPEndPoint(listen, ControlPort),
                new Dictionary<Guid, IPEndPoint> { { view.Peer, new IPEndPoint(remote, ControlPort) } }, key);
            if (asHost)
                round = new LanControlRound(socket, new LanHostCommit(view.Binding, request,
                    prepareDeadline, 15 * Stopwatch.Frequency), Stopwatch.Frequency / 8);
            else
                round = new LanControlRound(socket, new LanGuestCommit(view.Binding, view.Self, Guid.NewGuid),
                    8 * Stopwatch.Frequency
#if RA3_LAN_AUTO_TRIAL
                    , kind => {
                        if (kind != LanMessageKind.Committed || !File.Exists(Path.Combine(dir, Drop))) return false;
                        if (!loggedDrop)
                        {
                            loggedDrop = true;
                            Log("DROP Committed " + round.Attempt.ToString("N"));
                        }
                        return true;
                    }
#endif
                    );
            Log("BOUND " + (asHost ? "host " : "guest ") + BitConverter.ToString(view.Binding.Digest).Replace("-", "") +
                " local=" + listen);
            room = view;
        }

        enum BindResult { Attached, Retry, Compat }

        BindResult TryAttach(LanNativeRoom view, bool asHost)
        {
            bool runtimeReady = false;
            string reason = RuntimeIssue();
            BindResult result = BindResult.Compat;
            if (reason == null)
            {
                if (view.Binding == null)
                {
                    reason = view.Issue.ToString();
                    result = view.Issue == LanNativeRoom.RoomIssue.Content ||
                        view.Issue == LanNativeRoom.RoomIssue.LocalAddress ||
                        view.Issue == LanNativeRoom.RoomIssue.HostAddress ? BindResult.Compat : BindResult.Retry;
                }
                else if (!(runtimeReady = pair.CanLockExistingWorld()))
                {
                    reason = "PairNotReady";
                    result = BindResult.Retry;
                }
            }
            if (runtimeReady)
            {
                try { Attach(view, asHost); return BindResult.Attached; }
                catch (System.Net.Sockets.SocketException e)
                {
                    ClearRound();
                    reason = "Socket/" + e.SocketErrorCode;
                    result = BindResult.Retry;
                }
            }
            if (asHost)
            {
                if (lastHostWait != reason) Log("BIND-WAIT host " + request.ToString("N") + " " + reason);
                lastHostWait = reason;
            }
            else
            {
                if (lastGuestWait != reason) Log("BIND-WAIT guest " + reason);
                lastGuestWait = reason;
            }
            return result;
        }

        void PrepareGuest(LanNativeRoom view)
        {
            if (round != null)
            {
                if (SameBinding(room, view)) return;
                if (irrevocable || round.Irrevocable)
                {
                    quarantined = irrevocable = true;
                    ClearRound();
                    Log("BLOCK committed-guest-binding-changed");
                    return;
                }
                ClearRound();
            }
            TryAttach(view, false);
        }

        bool HostCheck(LanNativeRoom view, long now)
        {
            if (view == null || !view.IsHost || approved == null || !approved.SameLifetime(view) ||
                now >= requestDeadline || quarantined) return false;
            return approvedMode == LanAdmission.Compat ||
                (round != null && SameBinding(approved, view) && Healthy() &&
                    round.Decision(now, view.Binding, true) == LanAdmission.Turbo);
        }

        void Pump(LanNativeRoom view, long now)
        {
            if (view == null || quarantined || completed || admitted != null || now < nextPump) return;
            nextPump = now + Stopwatch.Frequency / 25;
            if (!view.IsHost) PrepareGuest(view);
            if (round != null)
            {
                round.Pump(now, view.Binding, Healthy() && pair.CanLockExistingWorld());
                if (!irrevocable && round.Irrevocable)
                    Log("COMMIT-FENCE " + round.Attempt.ToString("N"));
                irrevocable |= round.Irrevocable;
                if (!view.IsHost && round.Attempt != Guid.Empty) request = round.Attempt;
            }
        }

        void FinishHold(uint ui, long now)
        {
            if (heldUi != ui || now >= requestDeadline)
            {
                if (now >= requestDeadline && heldUi != 0)
                {
                    quarantined |= irrevocable;
                    heldUi = 0;
                    ClearRound();
                    Log("BLOCK timeout " + request.ToString("N"));
                }
                return;
            }
            var view = Current();
            if (view == null || quarantined || !view.IsHost ||
                BitConverter.ToUInt32(ReadLan(checked(ui + 8), 4), 0) != view.Session) return;
            if (round == null)
            {
                if (irrevocable) return;
                if (now < bindDeadline)
                {
                    if (now < nextPump) return;
                    nextPump = now + Stopwatch.Frequency / 25;
                    var binding = TryAttach(view, true);
                    if (binding == BindResult.Retry) return;
                    if (binding == BindResult.Attached) nextPump = 0;
                }
                else Log("BIND-EXPIRED " + request.ToString("N") + " " + (lastHostWait ?? "Unavailable"));
            }
            Pump(view, now);
            LanAdmission result = round == null || (!irrevocable && view.Binding == null)
                ? LanAdmission.Compat : round.Decision(now, view.Binding, Healthy());
            if (result == LanAdmission.Block) return;
            if (result == LanAdmission.Compat) ClearRound();
            heldUi = 0;
            approved = view;
            approvedMode = result;
            Log("DECIDED " + result + " " + request.ToString("N"));
            resumeCountdown(Ra3Address(ui));
        }

        int OnEvent(int kind, uint self, uint argument)
        {
            var gate = (LanNativeAdmissionProfile.Gate)kind;
            bool intercept = gate == LanNativeAdmissionProfile.Gate.Sender || gate == LanNativeAdmissionProfile.Gate.SharedStart ||
                gate == LanNativeAdmissionProfile.Gate.CountdownStart || (gate == LanNativeAdmissionProfile.Gate.Dispatcher && argument == 1);
            if (GetCurrentThreadId() != owner)
            {
                if (gate == LanNativeAdmissionProfile.Gate.World && (irrevocable || admittedMode == LanAdmission.Turbo))
                    Environment.FailFast("LAN Turbo world callback left the owner thread.");
                return intercept ? 1 : 0;
            }
            try
            {
                long now = Stopwatch.GetTimestamp();
                switch (gate)
                {
                    case LanNativeAdmissionProfile.Gate.Close:
                    case LanNativeAdmissionProfile.Gate.Unlink:
                        if (room != null && self == room.Lobby &&
                            (gate == LanNativeAdmissionProfile.Gate.Close || argument == room.Session))
                        {
                            if (admittedMode == LanAdmission.Turbo && !completed)
                                Environment.FailFast("LAN session was invalidated after native Turbo admission.");
                            Retire();
                            Log("RETIRED");
                        }
                        return 0;
                    case LanNativeAdmissionProfile.Gate.Pump:
                    case LanNativeAdmissionProfile.Gate.Service:
                        if (!completed && !restartRequired) Pump(Current(self), now);
                        return 0;
                    case LanNativeAdmissionProfile.Gate.CountdownStart:
                        if (heldUi != 0 || quarantined || restartRequired || sent != null || admitted != null) return 1;
                        var host = Current();
                        var countdown = ReadLan(self, 0x28);
                        if (host == null || !host.IsHost || BitConverter.ToUInt32(countdown, 0) != hold.CountdownVtable ||
                            BitConverter.ToUInt32(countdown, 8) != host.Session ||
                            BitConverter.ToUInt32(countdown, 0x24) > 1) return 1;
                        if (approved != null && !irrevocable) approved = null;
                        if (approved != null) return 1;
                        request = Guid.NewGuid();
                        heldUi = self;
                        bindDeadline = now + 3 * Stopwatch.Frequency;
                        prepareDeadline = now + 6 * Stopwatch.Frequency;
                        requestDeadline = now + 24 * Stopwatch.Frequency;
                        nextPump = 0;
                        lastHostWait = null;
                        Log("HELD " + request.ToString("N"));
                        return 1;
                    case LanNativeAdmissionProfile.Gate.CountdownTick:
                        if (!restartRequired && !completed && heldUi == 0)
                        {
                            var updating = Current();
                            if (updating != null && !updating.IsHost &&
                                BitConverter.ToUInt32(ReadLan(checked(self + 8), 4), 0) == updating.Session)
                                Pump(updating, now);
                        }
                        FinishHold(self, now);
                        return 0;
                    case LanNativeAdmissionProfile.Gate.Dispatcher:
                        return argument == 1 && !HostCheck(Current(), now) ? 1 : 0;
                    case LanNativeAdmissionProfile.Gate.Sender:
                        var outgoing = Current(self);
                        if ((argument & 255) != 0 || !HostCheck(outgoing, now) || sent != null)
                        {
                            Log("BLOCK native-send " + request.ToString("N"));
                            return 1;
                        }
                        sentMode = approvedMode == LanAdmission.Turbo ?
                            round.NativeStart(now, outgoing.Binding, Healthy()) : LanAdmission.Compat;
                        if (sentMode == LanAdmission.Block) return 1;
                        sent = outgoing;
                        Log("SEND " + sentMode + " " + request.ToString("N"));
                        return 0;
                    case LanNativeAdmissionProfile.Gate.SharedStart:
                        var entering = Current(self);
                        if (entering == null || quarantined || restartRequired || admitted != null || completed) return 1;
                        if (entering.IsHost)
                            admittedMode = sent != null && sent.SameLifetime(entering) &&
                                (sentMode == LanAdmission.Compat || (Healthy() && SameBinding(sent, entering)))
                                ? sentMode : LanAdmission.Block;
                        else if (round != null && round.Irrevocable)
                            admittedMode = round.NativeStart(now, entering.Binding, Healthy() && pair.CanLockExistingWorld());
                        else
                            admittedMode = irrevocable ? LanAdmission.Block : LanAdmission.Compat;
                        if (!world.Admit(lifetime, admittedMode))
                        {
                            Log("BLOCK shared-start");
                            return 1;
                        }
                        admitted = entering;
                        Log("ADMITTED " + admittedMode + " " + request.ToString("N"));
                        return 0;
                    case LanNativeAdmissionProfile.Gate.World:
                        if (admitted == null)
                        {
                            if (irrevocable || restartRequired)
                            {
                                if (BitConverter.ToUInt32(ReadLan(hold.SessionRoot, 4), 0) != 0)
                                    Environment.FailFast("LAN world entered without an admitted commit.");
                            }
                            return 0;
                        }
                        if (completed)
                        {
                            if (admittedMode == LanAdmission.Turbo && pair.Armed)
                                Environment.FailFast("LAN Turbo world was initialized twice.");
                            return 0;
                        }
                        uint current = BitConverter.ToUInt32(ReadLan(hold.SessionRoot, 4), 0);
                        var mode = current == admitted.Session ? world.Lock(lifetime, () => {
                            if (!Healthy()) return false;
                            batch.InvalidateWorldRows();
                            return pair.LockExistingWorld();
                        }) : LanAdmission.Block;
                        if (mode == LanAdmission.Block && admittedMode == LanAdmission.Turbo)
                            Environment.FailFast("LAN Turbo could not lock the bound world before initialization.");
                        completed = true;
                        Log("WORLD " + (mode == LanAdmission.Turbo ? "Turbo pair" : mode.ToString()) + " " + request.ToString("N"));
                        return 0;
                    default: return 0;
                }
            }
            catch (Exception e)
            {
                if (gate == LanNativeAdmissionProfile.Gate.World && admittedMode == LanAdmission.Turbo)
                    Environment.FailFast("LAN Turbo world admission failed.", e);
                if (irrevocable || (round != null && round.Irrevocable)) quarantined = irrevocable = true;
                else if (round != null) ClearRound();
                Log("GUARD " + gate + " " + e.GetType().Name);
                return intercept ? 1 : 0;
            }
        }

        public static LanAutoRuntime AddPatches(string dir, string hash, byte[] image, TurboPairArena pair, TurboBatchPhase batch,
            uint arm, Dictionary<uint, byte[]> originals, Dictionary<uint, byte[]> patches)
        {
            var hold = LanHoldProfile.Select(hash);
            if (hold == null) throw new InvalidDataException("Unsupported LAN control executable.");
            var native = hold == LanHoldProfile.Steam ? LanNativeAdmissionProfile.Steam : LanNativeAdmissionProfile.Trainer;
            var ui = hold.Plan(image, ReadLan);
            var sites = native.Plan(image, ReadLan);
            foreach (var site in native.LifecyclePlan(image, ReadLan)) sites.Add(site.Key, site.Value);
            foreach (uint site in new[] { hold.Dispatcher, hold.CountdownStart, hold.CountdownTick }) sites.Add(site, ui[site]);
            var allocation = VirtualAlloc(IntPtr.Zero, (UIntPtr)0x1000, MEM_COMMIT | MEM_RESERVE, 4);
            if (allocation == IntPtr.Zero) throw new InvalidOperationException("LAN control bridge allocation failed.");
            uint code = ReleaseVa(allocation), bridge = code + 0x800;
            Action<uint, byte[]> emit = (at, bytes) => Marshal.Copy(bytes, 0, Ra3Address(at), bytes.Length);
            emit(bridge, LanHoldRuntime.StartBridge(bridge, hold.CountdownStart, ui[hold.CountdownStart]));
            var runtime = new LanAutoRuntime(dir, hold, native, pair, batch, arm, bridge, hash);
            uint callback = ReleaseVa(Marshal.GetFunctionPointerForDelegate(runtime.callback));
            uint[] addresses = { native.Pump, native.Sender, native.SharedStart, native.Close, native.Unlink,
                hold.Dispatcher, hold.CountdownStart, hold.CountdownTick, native.WorldCall, native.Service };
            for (int i = 0; i < addresses.Length; ++i)
            {
                uint address = addresses[i], at = code + (uint)i * 0x80;
                byte[] stolen = sites[address];
                if (i == (int)LanNativeAdmissionProfile.Gate.World)
                    emit(at, LanHoldRuntime.Stub(at, address, stolen, callback, i, native.World));
                else
                    emit(at, LanNativeAdmissionProfile.BuildGate(at, address, callback, (LanNativeAdmissionProfile.Gate)i, stolen));
                originals.Add(address, stolen);
                patches.Add(address, ReleaseRel(address, at, 0xe9, stolen.Length));
            }
            uint old;
            if (!VirtualProtect(allocation, (UIntPtr)0x1000, 0x20, out old))
                throw new InvalidOperationException("LAN control bridge protection failed.");
            keepAlive = runtime;
            GC.KeepAlive(keepAlive);
            return runtime;
        }
    }
}
#endif
