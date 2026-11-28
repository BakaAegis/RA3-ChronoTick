using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

static partial class Program
{
    internal enum LanAdmission { Block, Compat, Turbo }
    internal enum LanMessageKind : byte { Prepare = 1, Ready = 2, Commit = 3, Committed = 4, Reject = 5 }
    internal enum LanRole : byte { Player = 1, Observer = 2 }

    internal sealed class LanWorldAdmission
    {
        enum Phase { Idle, NativeAdmitted, WorldLocked, Blocked }
        Phase phase;
        Guid roomLifetime;
        LanAdmission mode;

        public bool Admit(Guid lifetime, LanAdmission decision)
        {
            if (phase != Phase.Idle || lifetime == Guid.Empty ||
                (decision != LanAdmission.Compat && decision != LanAdmission.Turbo)) return false;
            roomLifetime = lifetime;
            mode = decision;
            phase = Phase.NativeAdmitted;
            return true;
        }

        public LanAdmission Lock(Guid lifetime, Func<bool> acquireTurbo)
        {
            if (phase != Phase.NativeAdmitted || lifetime != roomLifetime) return LanAdmission.Block;
            // Pair ownership and Batch activation must succeed as one Turbo authority change.
            // An acquisition error cannot reopen admission or select Compat.
            phase = Phase.Blocked;
            if (mode == LanAdmission.Turbo && (acquireTurbo == null || !acquireTurbo())) return LanAdmission.Block;
            phase = Phase.WorldLocked;
            return mode;
        }

        public bool Retire(Guid lifetime)
        {
            if (lifetime == Guid.Empty || lifetime != roomLifetime) return false;
            phase = Phase.Idle;
            roomLifetime = Guid.Empty;
            mode = LanAdmission.Block;
            return true;
        }
    }

    internal sealed class LanRoom
    {
        internal sealed class Seat
        {
            public readonly byte Slot;
            public readonly LanRole Role;
            public readonly Guid Peer;
            public Seat(byte slot, LanRole role, Guid peer) { Slot = slot; Role = role; Peer = peer; }
        }

        public readonly Guid Host;
        readonly Guid[] peers;
        readonly byte[] digest;
        public Guid[] Peers { get { return (Guid[])peers.Clone(); } }
        public byte[] Digest { get { return (byte[])digest.Clone(); } }
        public bool Matches(byte[] other) { return other != null && digest.SequenceEqual(other); }

        public LanRoom(Guid host, IEnumerable<Seat> roster, byte[] map, byte[] mod, byte[] settings, byte[] simulation)
        {
            var seats = roster.OrderBy(s => s.Slot).ToArray();
            if (host == Guid.Empty || seats.Length < 2 || seats.Length > 8 ||
                seats.Any(s => s.Slot >= 8 || s.Peer == Guid.Empty ||
                    (s.Role != LanRole.Player && s.Role != LanRole.Observer)) ||
                seats.Select(s => s.Peer).Distinct().Count() != seats.Length ||
                seats.Select(s => s.Slot).Distinct().Count() != seats.Length ||
                !seats.Any(s => s.Peer == host && s.Role == LanRole.Player))
                throw new ArgumentException("Invalid LAN roster.");
            Host = host;
            peers = seats.Select(s => s.Peer).ToArray();
            using (var bytes = new MemoryStream())
            using (var writer = new BinaryWriter(bytes))
            using (var sha = SHA256.Create())
            {
                writer.Write(Encoding.ASCII.GetBytes("RA3-ChronoTick LAN room v1\0"));
                writer.Write(host.ToByteArray());
                writer.Write((byte)seats.Length);
                foreach (var seat in seats)
                {
                    writer.Write(seat.Slot);
                    writer.Write((byte)seat.Role);
                    writer.Write(seat.Peer.ToByteArray());
                }
                foreach (var field in new[] { map, mod, settings, simulation })
                {
                    if (field == null || field.Length != 32) throw new ArgumentException("Expected SHA-256 field.");
                    writer.Write(field);
                }
                digest = sha.ComputeHash(bytes.ToArray());
            }
        }
    }

    internal sealed class LanMessage
    {
        public readonly LanMessageKind Kind;
        public readonly Guid Sender, Receiver, Attempt, Challenge;
        readonly byte[] room;
        public byte[] Room { get { return (byte[])room.Clone(); } }
        public bool For(LanRoom binding) { return binding.Matches(room); }
        public LanMessage(LanMessageKind kind, Guid sender, Guid receiver, Guid attempt, Guid challenge, byte[] room)
        {
            Kind = kind; Sender = sender; Receiver = receiver; Attempt = attempt; Challenge = challenge;
            if (room == null || room.Length != 32) throw new ArgumentException("Expected LAN room digest.");
            this.room = (byte[])room.Clone();
        }
        public bool Valid
        {
            get
            {
                return Kind >= LanMessageKind.Prepare && Kind <= LanMessageKind.Reject &&
                    Sender != Guid.Empty && Receiver != Guid.Empty && Sender != Receiver && Attempt != Guid.Empty &&
                    ((Kind == LanMessageKind.Prepare || Kind == LanMessageKind.Reject) == (Challenge == Guid.Empty));
            }
        }
    }

    internal sealed class LanHostCommit
    {
        enum Phase { Preparing, CommitPending, Committing, Ready, Compat, Blocked, Entered }
        readonly LanRoom room;
        readonly Guid attempt;
        readonly Guid[] guests;
        readonly Dictionary<Guid, Guid> ready = new Dictionary<Guid, Guid>();
        readonly HashSet<Guid> committed = new HashSet<Guid>();
        readonly long prepareDeadline, commitWindow;
        long commitDeadline;
        Phase phase;
        public bool Irrevocable { get { return phase == Phase.Committing || phase == Phase.Ready || phase == Phase.Blocked; } }
        public Guid Attempt { get { return attempt; } }

        public LanHostCommit(LanRoom room, Guid attempt, long prepareDeadline, long commitWindow)
        {
            if (attempt == Guid.Empty || prepareDeadline <= 0 || commitWindow <= 0)
                throw new ArgumentException("Invalid LAN attempt or time budget.");
            this.room = room; this.attempt = attempt;
            this.prepareDeadline = prepareDeadline; this.commitWindow = commitWindow;
            guests = room.Peers.Where(p => p != room.Host).ToArray();
        }

        public LanAdmission Update(long now, LanRoom current, bool healthy)
        {
            bool unchanged = current != null && current.Matches(room.Digest);
            if (phase == Phase.Preparing || phase == Phase.CommitPending)
            {
                if (!unchanged || !healthy || now >= prepareDeadline) phase = Phase.Compat;
            }
            else if (phase == Phase.Committing || phase == Phase.Ready)
            {
                if (!unchanged || !healthy || now >= commitDeadline) phase = Phase.Blocked;
            }
            if (phase == Phase.Compat && current != null && current.Host == room.Host) return LanAdmission.Compat;
            return phase == Phase.Ready ? LanAdmission.Turbo : LanAdmission.Block;
        }

        public void Receive(LanMessage message, long now, LanRoom current, bool healthy)
        {
            Update(now, current, healthy);
            if (!message.Valid || message.Receiver != room.Host || message.Attempt != attempt ||
                !message.For(room) || !guests.Contains(message.Sender)) return;
            if (phase == Phase.Preparing || phase == Phase.CommitPending)
            {
                if (message.Kind == LanMessageKind.Reject) { phase = Phase.Compat; return; }
                if (message.Kind != LanMessageKind.Ready) return;
                Guid previous;
                if (ready.TryGetValue(message.Sender, out previous) && previous != message.Challenge)
                {
                    phase = Phase.Compat;
                    return;
                }
                ready[message.Sender] = message.Challenge;
                if (ready.Count == guests.Length)
                {
                    phase = Phase.CommitPending;
                }
            }
            else if (phase == Phase.Committing && message.Kind == LanMessageKind.Committed &&
                ready[message.Sender] == message.Challenge)
            {
                committed.Add(message.Sender);
                if (committed.Count == guests.Length) phase = Phase.Ready;
            }
        }

        public LanMessage[] Retransmit(long now, LanRoom current, bool healthy)
        {
            Update(now, current, healthy);
            if (phase == Phase.Preparing)
                return guests.Where(g => !ready.ContainsKey(g)).Select(g => To(g, LanMessageKind.Prepare, Guid.Empty)).ToArray();
            if (phase == Phase.CommitPending)
            {
                // The caller may send immediately after this returns. Conservatively
                // forbid a Compat start even if SendTo subsequently reports an error.
                commitDeadline = checked(now + commitWindow);
                phase = Phase.Committing;
            }
            if (phase == Phase.Committing)
                return guests.Where(g => !committed.Contains(g)).Select(g => To(g, LanMessageKind.Commit, ready[g])).ToArray();
            return new LanMessage[0];
        }

        LanMessage To(Guid guest, LanMessageKind kind, Guid challenge)
        {
            return new LanMessage(kind, room.Host, guest, attempt, challenge, room.Digest);
        }

        public LanAdmission NativeStart(long now, LanRoom current, bool healthy)
        {
            LanAdmission mode = Update(now, current, healthy);
            if (mode != LanAdmission.Block) phase = Phase.Entered;
            return mode;
        }
    }

    internal sealed class LanGuestCommit
    {
        enum Phase { Idle, Prepared, Committed, Blocked, Entered }
        readonly LanRoom room;
        readonly Guid self;
        readonly Func<Guid> nonce;
        Phase phase;
        Guid attempt, challenge;
        long prepareUntil;
        public bool Irrevocable { get { return phase == Phase.Committed || phase == Phase.Blocked; } }
        public Guid Attempt { get { return attempt; } }

        public LanGuestCommit(LanRoom room, Guid self, Func<Guid> nonce)
        {
            if (self == room.Host || !room.Peers.Contains(self) || nonce == null)
                throw new ArgumentException("Unknown LAN guest.");
            this.room = room; this.self = self; this.nonce = nonce;
        }

        bool SameRoom(LanRoom current) { return current != null && current.Matches(room.Digest); }

        public LanMessage Receive(LanMessage message, long now, long prepareWindow, LanRoom current, bool healthy)
        {
            if (phase == Phase.Entered || phase == Phase.Blocked || !message.Valid || message.Sender != room.Host ||
                message.Receiver != self || !message.For(room)) return null;
            if (phase == Phase.Committed)
            {
                if (!healthy || !SameRoom(current)) { phase = Phase.Blocked; return null; }
                return message.Kind == LanMessageKind.Commit && message.Attempt == attempt && message.Challenge == challenge
                    ? Reply(LanMessageKind.Committed, attempt, challenge) : null;
            }
            if (phase == Phase.Prepared && now >= prepareUntil) phase = Phase.Idle;
            if (!healthy || !SameRoom(current))
                return message.Kind == LanMessageKind.Prepare ? Reply(LanMessageKind.Reject, message.Attempt, Guid.Empty) : null;
            if (message.Kind == LanMessageKind.Prepare)
            {
                if (phase == Phase.Idle)
                {
                    if (prepareWindow <= 0) throw new ArgumentException("Expected positive prepare window.");
                    challenge = nonce();
                    if (challenge == Guid.Empty) throw new InvalidOperationException("Empty LAN challenge.");
                    prepareUntil = checked(now + prepareWindow);
                    attempt = message.Attempt;
                    phase = Phase.Prepared;
                }
                return message.Attempt == attempt ? Reply(LanMessageKind.Ready, attempt, challenge) : null;
            }
            if (phase != Phase.Prepared || message.Kind != LanMessageKind.Commit ||
                message.Attempt != attempt || message.Challenge != challenge) return null;
            // Latch before producing the acknowledgement. A committed guest has no timeout-to-Compat.
            phase = Phase.Committed;
            return Reply(LanMessageKind.Committed, attempt, challenge);
        }

        LanMessage Reply(LanMessageKind kind, Guid id, Guid replyChallenge)
        {
            return new LanMessage(kind, self, room.Host, id, replyChallenge, room.Digest);
        }

        public LanAdmission NativeStart(LanRoom current, bool healthy)
        {
            if (phase == Phase.Blocked || phase == Phase.Entered) return LanAdmission.Block;
            if (phase == Phase.Committed)
            {
                if (!healthy || !SameRoom(current)) { phase = Phase.Blocked; return LanAdmission.Block; }
                phase = Phase.Entered;
                return LanAdmission.Turbo;
            }
            // Ready is a soft capability response, not a commit. Stock hosts never send Commit.
            if (current == null || current.Host != room.Host || !current.Peers.Contains(self)) return LanAdmission.Block;
            phase = Phase.Entered;
            return LanAdmission.Compat;
        }
    }

    internal static class LanWire
    {
        const int BodyLength = 102, Length = BodyLength + 32;
        static readonly byte[] Magic = Encoding.ASCII.GetBytes("RA3CT");

        public static byte[] Encode(LanMessage message, byte[] key)
        {
            if (!message.Valid || key == null || key.Length != 32) throw new ArgumentException("Invalid control datagram.");
            var data = new byte[Length];
            Buffer.BlockCopy(Magic, 0, data, 0, Magic.Length);
            data[5] = (byte)message.Kind;
            var ids = new[] { message.Sender, message.Receiver, message.Attempt, message.Challenge };
            for (int i = 0; i < ids.Length; i++) Buffer.BlockCopy(ids[i].ToByteArray(), 0, data, 6 + i * 16, 16);
            Buffer.BlockCopy(message.Room, 0, data, 70, 32);
            using (var mac = new HMACSHA256(key))
                Buffer.BlockCopy(mac.ComputeHash(data, 0, BodyLength), 0, data, BodyLength, 32);
            return data;
        }

        public static LanMessage Decode(byte[] data, int length, byte[] key)
        {
            if (data == null || length != Length || data.Length < Length || key == null || key.Length != 32) return null;
            if (!Magic.SequenceEqual(data.Take(Magic.Length))) return null;
            using (var mac = new HMACSHA256(key))
            {
                byte[] actual = mac.ComputeHash(data, 0, BodyLength);
                int difference = 0;
                for (int i = 0; i < actual.Length; i++) difference |= actual[i] ^ data[BodyLength + i];
                if (difference != 0) return null;
            }
            var message = new LanMessage((LanMessageKind)data[5], Id(data, 6), Id(data, 22),
                Id(data, 38), Id(data, 54), data.Skip(70).Take(32).ToArray());
            return message.Valid ? message : null;
        }

        static Guid Id(byte[] data, int offset)
        {
            var bytes = new byte[16];
            Buffer.BlockCopy(data, offset, bytes, 0, bytes.Length);
            return new Guid(bytes);
        }
    }

    internal sealed class LanControlSocket : IDisposable
    {
        readonly Socket socket;
        readonly Guid self;
        readonly byte[] key;
        readonly Dictionary<Guid, IPEndPoint> peers;
        readonly byte[] buffer = new byte[512];

        public LanControlSocket(Guid self, IPEndPoint local, IDictionary<Guid, IPEndPoint> peers, byte[] key)
        {
            if (self == Guid.Empty || local.AddressFamily != AddressFamily.InterNetwork ||
                local.Address.Equals(IPAddress.Any) || key == null || key.Length != 32 ||
                peers.Count < 1 || peers.Count > 7 || peers.ContainsKey(self) ||
                peers.Any(p => p.Key == Guid.Empty || p.Value.AddressFamily != AddressFamily.InterNetwork ||
                    p.Value.Address.Equals(IPAddress.Any) || p.Value.Port == 0 || p.Value.Equals(local)) ||
                peers.Values.Distinct().Count() != peers.Count)
                throw new ArgumentException("Invalid LAN control endpoints.");
            this.self = self;
            this.peers = peers.ToDictionary(p => p.Key, p => new IPEndPoint(p.Value.Address, p.Value.Port));
            this.key = (byte[])key.Clone();
            socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                socket.ExclusiveAddressUse = true;
                socket.Blocking = false;
                socket.Bind(local);
            }
            catch { socket.Dispose(); throw; }
        }

        public void Send(LanMessage message)
        {
            IPEndPoint target;
            if (message.Sender != self || !peers.TryGetValue(message.Receiver, out target))
                throw new InvalidOperationException("Unbound LAN destination.");
            try { socket.SendTo(LanWire.Encode(message, key), target); }
            catch (SocketException e) { if (e.SocketErrorCode != SocketError.WouldBlock) throw; }
        }

        public IPEndPoint Local { get { return (IPEndPoint)socket.LocalEndPoint; } }

        public LanMessage[] Poll()
        {
            var messages = new List<LanMessage>();
            for (int i = 0; i < 16; i++)
            {
                EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                int count;
                try { count = socket.ReceiveFrom(buffer, ref remote); }
                catch (SocketException e)
                {
                    if (e.SocketErrorCode == SocketError.WouldBlock) break;
                    if (e.SocketErrorCode == SocketError.MessageSize || e.SocketErrorCode == SocketError.ConnectionReset) continue;
                    throw;
                }
                var message = LanWire.Decode(buffer, count, key);
                IPEndPoint known;
                if (message != null && message.Receiver == self && peers.TryGetValue(message.Sender, out known) && known.Equals(remote))
                    messages.Add(message);
            }
            return messages.ToArray();
        }

        public void Dispose() { socket.Dispose(); Array.Clear(key, 0, key.Length); }
    }

    internal sealed class LanControlRound
    {
        readonly LanControlSocket channel;
        readonly LanHostCommit host;
        readonly LanGuestCommit guest;
        readonly long retryInterval, guestWindow;
        readonly Func<LanMessageKind, bool> drop;
        long nextSend;

        public LanControlRound(LanControlSocket channel, LanHostCommit host, long retryInterval,
            Func<LanMessageKind, bool> drop = null)
        {
            if (channel == null || host == null || retryInterval <= 0) throw new ArgumentException("Invalid host round.");
            this.channel = channel; this.host = host; this.retryInterval = retryInterval; this.drop = drop;
        }

        public LanControlRound(LanControlSocket channel, LanGuestCommit guest, long guestWindow,
            Func<LanMessageKind, bool> drop = null)
        {
            if (channel == null || guest == null || guestWindow <= 0) throw new ArgumentException("Invalid guest round.");
            this.channel = channel; this.guest = guest; this.guestWindow = guestWindow; this.drop = drop;
        }

        void Send(LanMessage message)
        {
            if (message != null && (drop == null || !drop(message.Kind))) channel.Send(message);
        }

        public void Pump(long now, LanRoom current, bool healthy)
        {
            foreach (var message in channel.Poll())
            {
                if (host != null) host.Receive(message, now, current, healthy);
                else Send(guest.Receive(message, now, guestWindow, current, healthy));
            }
            if (host != null && now >= nextSend)
            {
                nextSend = checked(now + retryInterval);
                foreach (var message in host.Retransmit(now, current, healthy)) Send(message);
            }
        }

        public LanAdmission NativeStart(long now, LanRoom current, bool healthy)
        {
            return host == null ? guest.NativeStart(current, healthy) : host.NativeStart(now, current, healthy);
        }

        public LanAdmission Decision(long now, LanRoom current, bool healthy)
        {
            return host == null ? LanAdmission.Block : host.Update(now, current, healthy);
        }

        public bool Irrevocable { get { return host == null ? guest.Irrevocable : host.Irrevocable; } }
        public Guid Attempt { get { return host == null ? guest.Attempt : host.Attempt; } }
    }
}
