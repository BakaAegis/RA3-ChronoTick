#if RA3_LAN_HOLD || RA3_LAN_AUTO
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

static partial class Program
{
    sealed class LanNativeAdmissionProfile
    {
        public readonly uint Pump, Sender, SharedStart, World, WorldCall;
        public readonly uint Close, Unlink, Definitions, Service;
        readonly uint vtable, hostStart, guestStart, localEndpoint, incoming;
        public static readonly LanNativeAdmissionProfile Steam = new LanNativeAdmissionProfile(
            0xC1D140, 0x6A4550, 0x6973F0, 0x6B9B10, 0x697486, 0x6AE0FE, 0x6B7DC0, 0x6AE060, 0x662D70, 0x533F32,
            0x697310, 0x66B830, 0xCEDE30, 0x6C4DA0);
        public static readonly LanNativeAdmissionProfile Trainer = new LanNativeAdmissionProfile(
            0xC15DE0, 0x6658E0, 0x658630, 0x67B140, 0x6586C6, 0x66F66E, 0xA2F530, 0x66F5D0, 0x623E40, 0x4F2622,
            0x658550, 0x62C940, 0xCE8CA0, 0x6863D0);

        LanNativeAdmissionProfile(uint vtable, uint pump, uint sender, uint sharedStart,
            uint hostStart, uint guestStart, uint localEndpoint, uint incoming, uint world, uint worldCall,
            uint close, uint unlink, uint definitions, uint service)
        {
            this.vtable = vtable; Pump = pump; Sender = sender; SharedStart = sharedStart;
            this.hostStart = hostStart; this.guestStart = guestStart; this.localEndpoint = localEndpoint;
            this.incoming = incoming; World = world; WorldCall = worldCall;
            Close = close; Unlink = unlink; Definitions = definitions;
            Service = service;
        }

        public Dictionary<uint, byte[]> Plan(byte[] image, Func<uint, int, byte[]> live)
        {
            var sites = new Dictionary<uint, byte[]> {
                { Pump, ReleaseHex("80795900750B") },
                { Sender, ReleaseHex("81ECD8010000") },
                { SharedStart, ReleaseHex("83EC0C5557") },
                { WorldCall, ReleaseRel(WorldCall, World, 0xe8, 5) }
            };
            var edges = new Dictionary<uint, byte[]>(sites) {
                { vtable + 0x5c, BitConverter.GetBytes(Sender) },
                { vtable + 0x90, BitConverter.GetBytes(Pump) },
                { vtable + 0xa4, BitConverter.GetBytes(SharedStart) },
                { vtable + 0xf8, BitConverter.GetBytes(localEndpoint) },
                { localEndpoint, ReleaseHex("8D4160C3") },
                { incoming, ReleaseHex("568BF1807E590057") },
                { hostStart, ReleaseHex("8B168B82A40000008BCEFFD0") },
                { guestStart, ReleaseHex("8B168B82A40000008BCEFFD0") },
                { World, ReleaseHex(this == Steam ? "83EC108B0D1C81CE00" : "83EC108B0D8C2FCE00") }
            };
            foreach (var edge in edges)
                if (!ReleaseSlice(image, edge.Key, edge.Value.Length).SequenceEqual(edge.Value) ||
                    (live != null && !live(edge.Key, edge.Value.Length).SequenceEqual(edge.Value)))
                    throw new InvalidDataException("LAN admission anchor mismatch at " + edge.Key.ToString("X8"));
            return sites;
        }

        public Dictionary<uint, byte[]> LifecyclePlan(byte[] image, Func<uint, int, byte[]> live)
        {
            byte[] unlink = ReleaseHex("8B5424043915").Concat(BitConverter.GetBytes(
                this == Steam ? 0xCE8C04u : 0xCE3A74u)).ToArray();
            var sites = new Dictionary<uint, byte[]> {
                { Close, ReleaseHex("81ECE0010000") }, { Unlink, unlink },
                { Service, ReleaseHex("558BEC83E4F8") }
            };
            var edges = new Dictionary<uint, byte[]>(sites) {
                { vtable + 0x10, BitConverter.GetBytes(Close) },
                { vtable + 0x14, BitConverter.GetBytes(Service) },
                { incoming + 0xd6, ReleaseRel(incoming + 0xd6, Unlink, 0xe8, 5) },
                { this == Steam ? 0x66B7C0u : 0x62C8D0u, ReleaseHex(this == Steam ?
                    "8B41188B0D30DECE0050E8D1EC20008BC8E9AAEC2000" :
                    "8B41188B0DA08CCE0050E811FB20008BC8E9EAFA2000") },
                { this == Steam ? 0x87A480u : 0x83C3D0u, ReleaseHex("8B018B400483F802740883F804740333C0C3B801000000C3") },
                { this == Steam ? 0x6857DCu : 0x646B3Cu, ReleaseHex("8B4348") },
            };
            foreach (var edge in edges)
                if (!ReleaseSlice(image, edge.Key, edge.Value.Length).SequenceEqual(edge.Value) ||
                    (live != null && !live(edge.Key, edge.Value.Length).SequenceEqual(edge.Value)))
                    throw new InvalidDataException("LAN lifecycle anchor mismatch at " + edge.Key.ToString("X8"));
            return sites;
        }

        public enum Gate { Pump, Sender, SharedStart, Close, Unlink, Dispatcher, CountdownStart, CountdownTick, World, Service }

        public static byte[] BuildGate(uint at, uint site, uint callback, Gate gate, byte[] original)
        {
            var a = new Asm(at);
            a.E(0x9c, 0x60, 0xfc, 0x8b, 0xec, 0x81, 0xec); a.D(0x210);
            a.E(0x83, 0xe4, 0xf0, 0x0f, 0xae, 0x04, 0x24);
            if (gate == Gate.Sender || gate == Gate.Unlink || gate == Gate.Dispatcher) a.E(0xff, 0x75, 0x28);
            else a.E(0x6a, 0);
            a.E(0xff, 0x75, 0x18, 0x6a, (byte)gate, 0xb8); a.D(callback);
            a.E(0xff, 0xd0, 0x0f, 0xae, 0x0c, 0x24, 0x8b, 0xe5);
            if (gate == Gate.Sender || gate == Gate.SharedStart || gate == Gate.CountdownStart || gate == Gate.Dispatcher)
            {
                a.E(0x85, 0xc0); a.J(0x74, "stock");
                a.E(0x61, 0x9d);
                if (gate == Gate.Sender) a.E(0xc2, 4, 0);
                else a.E(0xc3);
                a.L("stock");
            }
            a.E(0x61, 0x9d);
            if (gate == Gate.Pump)
            {
                // Relocate the stolen conditional edge, not its original rel8.
                a.E(original.Take(4).ToArray());
                a.J(0x74, "has-lobby");
                a.Rel(0xe9, site + 0x11);
                a.L("has-lobby");
            }
            else a.E(original);
            a.Rel(0xe9, site + (uint)original.Length);
            return a.Done(0x80);
        }
    }
}
#endif
