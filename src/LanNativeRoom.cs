#if RA3_LAN_AUTO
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
    sealed class LanNativeRoom
    {
        public enum RoomIssue
        {
            None, LocalAddress, HostAddress, Content, MapName, MapChecksum, MapSize,
            SeatKind, SeatAddress, SeatPort, SeatCount, Faction, Unreadable, Invalid
        }

        public readonly uint Lobby, Session;
        public readonly bool IsHost, UsesAlternateAddress;
        public readonly Guid Self, Peer;
        public readonly LanRoom Binding;
        public readonly RoomIssue Issue;

        LanNativeRoom(uint lobby, uint session, bool isHost, Guid self, Guid peer, LanRoom binding,
            RoomIssue issue = RoomIssue.None, bool usesAlternateAddress = false)
        {
            Lobby = lobby; Session = session; IsHost = isHost; Self = self; Peer = peer; Binding = binding;
            Issue = issue; UsesAlternateAddress = usesAlternateAddress;
        }

        public bool SameLifetime(LanNativeRoom other)
        {
            return other != null && Lobby == other.Lobby && Session == other.Session && IsHost == other.IsHost;
        }

        static uint Word(byte[] bytes, int offset) { return BitConverter.ToUInt32(bytes, offset); }
        static ushort Port(byte[] bytes, int offset) { return BitConverter.ToUInt16(bytes, offset); }
        internal static uint IPv4(IPAddress address)
        {
            if (address.AddressFamily != AddressFamily.InterNetwork) throw new InvalidDataException("IPv4 required.");
            var bytes = address.GetAddressBytes();
            return (uint)bytes[0] << 24 | (uint)bytes[1] << 16 | (uint)bytes[2] << 8 | bytes[3];
        }
        static Guid Id(uint ip)
        {
            return new Guid(unchecked((int)ip), 0x3341, 0x4C4E, new byte[8]);
        }
        static byte[] Hash(byte[] data) { using (var sha = SHA256.Create()) return sha.ComputeHash(data); }

        static bool Observer(Func<uint, int, byte[]> read, uint global, uint faction)
        {
            uint options = Word(read(global, 4), 0);
            var array = read(checked(options + 0x24), 8);
            uint begin = Word(array, 0), end = Word(array, 4);
            if (begin == 0 || end <= begin || end - begin > 4096 || ((end - begin) & 3) != 0)
                throw new InvalidDataException("Invalid LAN faction table.");
            uint entry = Word(read(checked(begin + (faction < (end - begin) / 4 ? faction * 4 : 0)), 4), 0);
            if (entry == 0) entry = Word(read(begin, 4), 0);
            uint definition = Word(read(entry, 4), 0);
            uint type = Word(read(checked(definition + 4), 4), 0);
            return type == 2 || type == 4;
        }

        static string MapName(Func<uint, int, byte[]> read, uint address)
        {
            if (address < 0x10004) throw new InvalidDataException("No native LAN map.");
            int length = Port(read(address - 4, 2), 0);
            if (length == 0 || length > 512) throw new InvalidDataException("Invalid LAN map length.");
            var bytes = read(address, length);
            if (bytes.Any(b => b < 32 || b >= 127)) throw new InvalidDataException("Unsupported LAN map name.");
            string name = Encoding.ASCII.GetString(bytes).Replace('\\', '/').TrimEnd('/');
            name = name.Substring(name.LastIndexOf('/') + 1).ToLowerInvariant();
            if (name.EndsWith(".map", StringComparison.Ordinal)) name = name.Substring(0, name.Length - 4);
            if (name.Length == 0 || name.Any(c => !(char.IsLetterOrDigit(c) || c == '_' || c == '-' || c == ' ')))
                throw new InvalidDataException("Unsupported LAN map identity.");
            return name;
        }

        public static LanNativeRoom Capture(LanHoldProfile hold, LanNativeAdmissionProfile native,
            Func<uint, int, byte[]> read, uint expectedLobby, uint localIp, uint peerIp, byte[] content, byte[] contract,
            bool verifiedStockArchives = false)
        {
            uint lobby = Word(read(hold.Lobby, 4), 0);
            if (lobby == 0 || (expectedLobby != 0 && expectedLobby != lobby)) return null;
            var owner = read(lobby, 0x66);
            uint session = Word(owner, 0x5c);
            if (Word(owner, 0) != hold.Vtable || owner[0x59] != 0 || session == 0) return null;
            var header = read(session, 0x13a);
            if (header[0x2c] == 0 || header[0x2d] != 0) return null;
            uint address = Word(owner, 0x60), host = Word(header, 0x134);
            bool isHost = address != 0 && address == host && Port(owner, 0x64) == Port(header, 0x138);
            Func<RoomIssue, LanNativeRoom> bare = issue =>
                new LanNativeRoom(lobby, session, isHost, Guid.Empty, Guid.Empty, null, issue);
            if (address != localIp && address != peerIp) return bare(RoomIssue.LocalAddress);
            if (host != localIp && host != peerIp) return bare(RoomIssue.HostAddress);
            if (content == null || contract == null) return bare(RoomIssue.Content);
            try
            {
                var seats = new List<LanRoom.Seat>();
                byte[] map, settings;
                using (var data = new MemoryStream())
                using (var output = new BinaryWriter(data))
                {
                    try { output.Write(MapName(read, Word(header, 0x34))); }
                    catch (InvalidDataException) { return bare(RoomIssue.MapName); }
                    uint checksum = Word(header, 0x40), size = Word(header, 0x44);
                    if (checksum == 0) return bare(RoomIssue.MapChecksum);
                    // The stock LAN path can report zero MS. Keep it in the
                    // binding so unknown and reported sizes never compare equal.
                    if (size == 0 && !verifiedStockArchives) return bare(RoomIssue.MapSize);
                    output.Write(checksum);
                    output.Write(size);
                    map = Hash(data.ToArray());
                    data.SetLength(0);
                    // Use the settings serialized by the original lobby; skip local
                    // pointers, readiness bits, timestamps and transport bookkeeping.
                    output.Write(Port(header, 0x48));
                    output.Write(Word(header, 0x4c));
                    output.Write(header, 0x5c, 0x3c); // includes GSID at +0x94
                    for (byte slot = 0; slot < 6; slot++)
                    {
                        uint pointer = Word(header, 4 + 4 * slot);
                        byte[] row = pointer == 0 ? null : read(pointer, 0x50);
                        uint kind = row == null ? uint.MaxValue : Word(row, 4);
                        output.Write(kind);
                        if (kind == uint.MaxValue || kind == 0 || kind == 1) continue;
                        if (kind > 6) return bare(RoomIssue.SeatKind);
                        foreach (int offset in new[] { 0x0c, 0x10, 0x18, 0x1c, 0x20 })
                            output.Write(unchecked((byte)Word(row, offset)));
                        if (kind != 6)
                        {
                            output.Write(row[0x4c]);
                            continue;
                        }
                        uint ip = Word(row, 0x38);
                        if (ip != localIp && ip != peerIp) return bare(RoomIssue.SeatAddress);
                        ushort port = Port(row, 0x3c);
                        if (port == 0 || (ip == host && port != Port(header, 0x138)) ||
                            (ip == address && port != Port(owner, 0x64))) return bare(RoomIssue.SeatPort);
                        output.Write(ip);
                        output.Write(port);
                        output.Write(row[0x40]);
                        LanRole role;
                        try { role = Observer(read, native.Definitions, Word(row, 0x18)) ? LanRole.Observer : LanRole.Player; }
                        catch (InvalidDataException) { return bare(RoomIssue.Faction); }
                        seats.Add(new LanRoom.Seat(slot, role, Id(ip)));
                    }
                    settings = Hash(data.ToArray());
                }
                if (seats.Count != 2 || !seats.Any(s => s.Peer == Id(localIp)) ||
                    !seats.Any(s => s.Peer == Id(peerIp))) return bare(RoomIssue.SeatCount);
                var binding = new LanRoom(Id(host), seats, map, content, settings, contract);
                bool alternate = address != localIp;
                return new LanNativeRoom(lobby, session, isHost, Id(address), Id(alternate ? localIp : peerIp), binding,
                    usesAlternateAddress: alternate);
            }
            catch (ArgumentException) { return bare(RoomIssue.Invalid); }
            catch (InvalidDataException) { return bare(RoomIssue.Unreadable); }
            catch (IOException) { return bare(RoomIssue.Unreadable); }
            catch (OverflowException) { return bare(RoomIssue.Invalid); }
        }
    }

    static class LanContent
    {
#if RA3_V03_RELEASE
        internal static string StockConfig(string[] arguments, string root, string cwd)
        {
            string config = null;
            for (int i = 1; i < arguments.Length; i++)
            {
                switch (arguments[i].ToLowerInvariant())
                {
                    case "-win":
                    case "-fullscreen":
                        break;
                    case "-xres":
                    case "-yres":
                        int size;
                        if (++i == arguments.Length || !int.TryParse(arguments[i], out size) || size <= 0)
                            throw new InvalidDataException("Invalid display option.");
                        break;
                    case "-config":
                        if (config != null || ++i == arguments.Length)
                            throw new InvalidDataException("Expected one content config.");
                        config = Path.GetFullPath(Path.Combine(cwd, arguments[i]));
                        break;
                    default:
                        throw new InvalidDataException("Unsupported launch option for LAN Turbo.");
                }
            }
            var expected = Path.GetFullPath(Path.Combine(root, "RA3_english_1.12.SkuDef"));
            if (!expected.Equals(config, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Expected the stock English 1.12 content chain.");
            return expected;
        }

        public static byte[] StockFingerprint(string[] arguments, string root, string cwd)
        {
            return StockFingerprint(root, StockConfig(arguments, root, cwd));
        }
#else
        public static byte[] StockFingerprint(string[] arguments, string root)
        {
            if (arguments.Length != 8 || arguments[1] != "-config" || arguments[3] != "-xres" ||
                arguments[4] != "1280" || arguments[5] != "-yres" || arguments[6] != "960" || arguments[7] != "-win")
                throw new InvalidDataException("Unsupported LAN trial launch or Mod override.");
            root = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
            string expected = Path.Combine(root, "RA3_english_1.12.SkuDef");
            if (!Path.GetFullPath(arguments[2]).Equals(expected, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Expected the stock English 1.12 content chain.");
            return StockFingerprint(root, expected);
        }
#endif

        static byte[] StockFingerprint(string root, string expected)
        {
            using (var sha = SHA256.Create())
            using (var index = new MemoryStream())
            using (var writer = new BinaryWriter(index))
            {
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                Fingerprint(root, Path.GetFileName(expected), seen, writer, sha, 0);
                return sha.ComputeHash(index.ToArray());
            }
        }

        static string Ordinary(string root, string relative, string extension)
        {
            if (Path.IsPathRooted(relative) || !Path.GetExtension(relative).Equals(extension, StringComparison.OrdinalIgnoreCase) ||
                relative.Split('\\', '/').Any(p => p == "" || p == "." || p == ".." || p.Contains(":")))
                throw new InvalidDataException("Invalid stock content path.");
            string path = root;
            foreach (string part in relative.Split('\\', '/'))
            {
                path = Path.Combine(path, part);
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException("Linked stock content.");
            }
            return path;
        }

        static void Fingerprint(string root, string relative, HashSet<string> seen, BinaryWriter output, SHA256 sha, int depth)
        {
            string path = Ordinary(root, relative, ".skudef");
            if (depth >= 16 || !seen.Add(path) || new FileInfo(path).Length > 16384)
                throw new InvalidDataException("Invalid stock SkuDef chain.");
            foreach (string line in File.ReadAllLines(path))
            {
                string[] words = line.Trim().Split(new[] { ' ', '\t' }, 2, StringSplitOptions.RemoveEmptyEntries);
                if (words.Length == 0) continue;
                if (words.Length != 2) throw new InvalidDataException("Unsupported SkuDef directive.");
                output.Write(words[0]);
                output.Write(words[1].ToLowerInvariant());
                switch (words[0])
                {
                    case "set-exe":
                        if (!words[1].StartsWith("Data\\ra3_1.", StringComparison.OrdinalIgnoreCase) ||
                            !words[1].EndsWith(".game", StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException("Unexpected stock executable directive.");
                        break;
                    case "set-search-path":
                        if (words[1] != "big:;." && words[1] != ".;big:")
                            throw new InvalidDataException("Unexpected stock search path.");
                        break;
                    case "add-config":
                        Fingerprint(root, words[1], seen, output, sha, depth + 1);
                        break;
                    case "add-big":
                        using (var archive = File.OpenRead(Ordinary(root, words[1], ".big")))
                            output.Write(sha.ComputeHash(archive));
                        break;
                    default:
                        throw new InvalidDataException("Unsupported SkuDef directive: " + words[0]);
                }
            }
        }
    }
}
#endif
