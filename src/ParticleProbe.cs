using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;

static partial class Program
{
    const uint ParticleScan = 0x6C6C4D, ParticleScanEnd = 0x6C6CB0;
    const uint ParticleVertexWriter = 0x6B99D0;
    const uint GameLogicPointer = 0xCD8CE4, LogicFrameOffset = 0x50;
    const int ProbeCapacity = 1 << 19, ProbeRecordSize = 32;
    const int ProbeHeaderSize = 64, LogicCapacity = 18000;

    // Exact instructions reproduced in the diagnostic trampoline.
    static readonly byte[] ParticleScanStock = {
        0x8B,0x43,0x0C,0x8B,0x50,0x08,0x8B,0x48,0x0C,0x83,0xC4,0x08,
        0x3B,0xD1,0x89,0x54,0x24,0x10,0x89,0x4C,0x24,0x14,0x74,0x4B,
        0x8B,0x02,0x8B,0x70,0x10,0x8B,0x68,0x14,0x3B,0xF5,0x74,0x34,
        0x8B,0x0E,0x8B,0x44,0x24,0x28,0x39,0x41,0x4C,0x75,0x1E,
        0x8B,0x41,0x50,0x0F,0xAF,0x43,0x24,0x8D,0x14,0x80,0x8B,0x44,0x24,0x1C,
        0x8D,0x14,0xD0,0x52,0x51,0x8B,0xCB,0xE8,0x3A,0x2D,0xFF,0xFF,
        0x8B,0x54,0x24,0x10,0x83,0xC6,0x04,0x3B,0xF5,0x75,0xD0,
        0x8B,0x4C,0x24,0x14,0x83,0xC2,0x04,0x3B,0xD1,0x89,0x54,0x24,0x10,0x75,0xB5
    };

    static int RunParticleProbe(string dir, ProcessModule executable)
    {
        string log = Path.Combine(dir, "RA3ParticleProbe.log");
        int pid = Process.GetCurrentProcess().Id;
        try
        {
            var build = FindRa3Build(executable.FileName, File.ReadAllBytes(executable.FileName));
            if (build == null || build.Name != "trainer-compatible" || executable.BaseAddress.ToInt64() != ImageBase)
                throw new InvalidOperationException("Unsupported executable for particle diagnostics.");
            if (!ParticleScanStock.SequenceEqual(Read(IntPtr.Zero, ParticleScan, ParticleScanStock.Length)))
                throw new InvalidOperationException("Live particle scan instructions differ from the verified build.");

            uint qpc = ProbeWin32("QueryPerformanceCounter");
            uint threadId = ProbeWin32("GetCurrentThreadId");
            var data = VirtualAlloc(IntPtr.Zero, (UIntPtr)(ProbeHeaderSize + ProbeCapacity * ProbeRecordSize),
                                    MEM_COMMIT | MEM_RESERVE, 0x04);
            var code = Alloc(IntPtr.Zero, 4096);
            if (data == IntPtr.Zero || code == IntPtr.Zero)
                throw new InvalidOperationException("Could not allocate diagnostic buffers.");

            uint va = unchecked((uint)code.ToInt32());
            uint state = unchecked((uint)data.ToInt32());
            Write(IntPtr.Zero, va, BuildParticleProbe(va, state, qpc, threadId,
                  ParticleScan + 6, ParticleScanEnd, ParticleVertexWriter, ProbeCapacity));
            var jump = new Asm(ParticleScan);
            jump.Rel(0xE9, va);
            jump.E(0x90);

            string basename = Path.Combine(dir, "RA3ParticleProbe." + pid);
            File.WriteAllText(log, "Particle probe ready, stock pacing.\r\nStop marker: " + basename + ".stop\r\n");
            // Start the exporter before changing any game instructions.
            var ready = new ManualResetEvent(false);
            var worker = new Thread(() => {
                ready.WaitOne();
                if (Marshal.ReadInt32(data) == 0) return;
                try { CollectParticleProbe(data, basename, log); }
                catch (Exception e)
                {
                    try { File.AppendAllText(log, "Capture failed: " + e.Message + "\r\n"); } catch { }
                }
            }) { IsBackground = true };
            worker.Start();
            try
            {
                Write(IntPtr.Zero, ParticleScan, jump.Done(6));
                FlushCode(IntPtr.Zero);
                Marshal.WriteInt32(data, 1);
            }
            finally { ready.Set(); }
        }
        catch (Exception e)
        {
            try { File.WriteAllText(log, "Particle probe unavailable: " + e.Message + "\r\n"); } catch { }
        }
        // The DX9 proxy enables its FPS-patch exception handler only on return value 1.
        return 0;
    }

    // The scan uses 32 bytes of call-local scratch. Only original stack operands
    // need adjustment. Traversal, original calls, and register results are preserved.
    static byte[] BuildParticleProbe(uint code, uint state, uint qpc, uint threadId,
                                     uint stockResume, uint scanEnd, uint writer, int capacity)
    {
        var a = new Asm(code);
        a.E(0x9C, 0x83, 0x3D); a.D(state); a.E(0x00); // pushfd; cmp [enabled],0
        a.J(0x74, "stock");
        a.E(0x9D, 0x8D, 0x64, 0x24, 0xE0);            // popfd; lea esp,[esp-32]
        a.E(0xC7, 0x44, 0x24, 0x10); a.D(0);        // groups
        a.E(0xC7, 0x44, 0x24, 0x14); a.D(0);        // entries
        SaveProbeState(a);
        ReadProbeClock(a, qpc, 0);
        RestoreProbeState(a);

        a.E(0x8B, 0x43, 0x0C, 0x8B, 0x50, 0x08, 0x8B, 0x48, 0x0C);
        // Defer the original add esp,8, so the original scan's stack operands
        // are displaced by 40 bytes (32 bytes of scratch and two arguments).
        a.E(0x3B, 0xD1, 0x89, 0x54, 0x24, 0x38, 0x89, 0x4C, 0x24, 0x3C);
        a.J(0x74, "done");
        a.L("group");
        a.E(0x8B, 0x02, 0x8B, 0x70, 0x10, 0x8B, 0x68, 0x14);
        a.E(0x50, 0x8B, 0xC5, 0x2B, 0xC6, 0xC1, 0xE8, 0x02,
            0x01, 0x44, 0x24, 0x18, 0xFF, 0x44, 0x24, 0x14, 0x58); // count groups and entries
        a.E(0x3B, 0xF5);
        a.J(0x74, "nextGroup");
        a.L("entry");
        a.E(0x8B, 0x0E, 0x8B, 0x44, 0x24, 0x50, 0x39, 0x41, 0x4C);
        a.J(0x75, "nextEntry");
        a.E(0x8B, 0x41, 0x50, 0x0F, 0xAF, 0x43, 0x24, 0x8D, 0x14, 0x80,
            0x8B, 0x44, 0x24, 0x44, 0x8D, 0x14, 0xD0, 0x52, 0x51, 0x8B, 0xCB);
        a.Rel(0xE8, writer);
        a.E(0x8B, 0x54, 0x24, 0x38);
        a.L("nextEntry");
        a.E(0x83, 0xC6, 0x04, 0x3B, 0xF5);
        a.J(0x75, "entry");
        a.E(0x8B, 0x4C, 0x24, 0x3C);
        a.L("nextGroup");
        a.E(0x83, 0xC2, 0x04, 0x3B, 0xD1, 0x89, 0x54, 0x24, 0x38);
        a.J(0x75, "group");
        a.L("done");

        SaveProbeState(a);
        ReadProbeClock(a, qpc, 8);
        a.E(0xF0, 0xFF, 0x05); a.D(state + 8);       // lock inc [active]
        a.E(0x83, 0x3D); a.D(state); a.E(0);
        a.J(0x74, "release");
        a.E(0xB8); a.D(threadId); a.E(0xFF, 0xD0, 0x89, 0xC3); // call GetCurrentThreadId; mov ebx,eax
        a.E(0xB8); a.D(1);
        a.E(0xF0, 0x0F, 0xC1, 0x05); a.D(state + 4); // lock xadd [count],eax
        a.E(0x3D); a.D((uint)capacity);
        a.J(0x73, "release");
        a.E(0xC1, 0xE0, 0x05, 0x05); a.D(state + ProbeHeaderSize);
        for (byte offset = 0; offset < 24; offset += 4)
            a.E(0x8B, 0x55, (byte)(36 + offset), 0x89, 0x50, offset);
        a.E(0x89, 0x58, 0x18);                       // record thread ID
        a.L("release");
        a.E(0xF0, 0xFF, 0x0D); a.D(state + 8);       // lock dec [active]
        RestoreProbeState(a);
        a.E(0x8D, 0x64, 0x24, 0x28);                // drop scratch and original two arguments
        a.Rel(0xE9, scanEnd);
        a.L("stock");
        a.E(0x9D, 0x8B, 0x43, 0x0C, 0x8B, 0x50, 0x08);
        a.Rel(0xE9, stockResume);
        return a.Done(4096);
    }

    static void SaveProbeState(Asm a)
    {
        a.E(0x9C, 0x60, 0x8B, 0xEC, 0x83, 0xE4, 0xF0,
            0x81, 0xEC, 0x00, 0x02, 0x00, 0x00, 0x0F, 0xAE, 0x04, 0x24, 0xDB, 0xE3);
        // pushfd; pushad; mov ebp,esp; align stack; fxsave [esp]; fninit
    }

    static void ReadProbeClock(Asm a, uint qpc, byte offset)
    {
        byte local = (byte)(36 + offset);
        a.E(0xC7, 0x45, local); a.D(0);
        a.E(0xC7, 0x45, (byte)(local + 4)); a.D(0);
        a.E(0x8D, 0x45, local, 0x50, 0xB8); a.D(qpc); a.E(0xFF, 0xD0);
    }

    static void RestoreProbeState(Asm a)
    {
        a.E(0x0F, 0xAE, 0x0C, 0x24, 0x8B, 0xE5, 0x61, 0x9D); // fxrstor; mov esp,ebp; popad; popfd
    }

    struct LogicProbeSample
    {
        public long Qpc;
        public uint Instance, Frame;
    }

    static unsafe void CollectParticleProbe(IntPtr data, string basename, string log)
    {
        var logic = new LogicProbeSample[LogicCapacity];
        var word = new byte[4];
        int samples = 0;
        var process = GetCurrentProcess();
        while (samples < logic.Length && Marshal.ReadInt32(data, 4) < ProbeCapacity &&
               !File.Exists(basename + ".stop"))
        {
            LogicProbeSample sample;
            if (TryReadLogicProbeSample(process, word, out sample)) logic[samples++] = sample;
            Thread.Sleep(100);
        }

        Interlocked.Exchange(ref *(int*)data.ToPointer(), 0);
        while (Marshal.ReadInt32(data, 8) != 0) Thread.Sleep(1);
        int count = Math.Min(ProbeCapacity, Marshal.ReadInt32(data, 4));
        using (var output = new StreamWriter(basename + ".particles.csv"))
        {
            output.WriteLine("qpc_start,qpc_end,groups,entries,thread_id");
            for (int i = 0; i < count; i++)
            {
                var record = IntPtr.Add(data, ProbeHeaderSize + i * ProbeRecordSize);
                long start = Marshal.ReadInt64(record), end = Marshal.ReadInt64(record, 8);
                if (start <= 0 || end < start) continue;
                output.WriteLine(string.Format(CultureInfo.InvariantCulture, "{0},{1},{2},{3},{4}",
                    start, end, Marshal.ReadInt32(record, 16), Marshal.ReadInt32(record, 20), Marshal.ReadInt32(record, 24)));
            }
        }
        using (var output = new StreamWriter(basename + ".logic.csv"))
        {
            output.WriteLine("qpc,logic_instance,logic_frame");
            for (int i = 0; i < samples; i++)
                WriteLogicProbeSample(output, logic[i]);
        }
        File.AppendAllText(log, string.Format(CultureInfo.InvariantCulture,
            "Exported {0} scan records and {1} logic samples. QPC frequency: {2} Hz.\r\n",
            count, samples, Stopwatch.Frequency));
    }

    static bool TryReadLogicProbeSample(IntPtr process, byte[] word, out LogicProbeSample sample)
    {
        uint instance, frame, after;
        sample = default(LogicProbeSample);
        if (!ReadProbeWord(process, GameLogicPointer, word, out instance) || instance == 0 ||
            !ReadProbeWord(process, instance + LogicFrameOffset, word, out frame) ||
            !ReadProbeWord(process, GameLogicPointer, word, out after) || instance != after)
            return false;
        sample = new LogicProbeSample { Qpc = Stopwatch.GetTimestamp(), Instance = instance, Frame = frame };
        return true;
    }

    static void WriteLogicProbeSample(StreamWriter output, LogicProbeSample sample)
    {
        output.WriteLine(string.Format(CultureInfo.InvariantCulture, "{0},{1},{2}",
            sample.Qpc, sample.Instance, sample.Frame));
    }

    static bool ReadProbeWord(IntPtr process, uint address, byte[] word, out uint value)
    {
        UIntPtr read;
        bool ok = ReadProcessMemory(process, Ra3Address(address), word, (UIntPtr)4, out read) && read.ToUInt32() == 4;
        value = ok ? BitConverter.ToUInt32(word, 0) : 0;
        return ok;
    }

    static IntPtr Ra3Address(uint address)
    {
        return IntPtr.Size == 4 ? new IntPtr(unchecked((int)address)) : new IntPtr((long)address);
    }

    static uint ProbeWin32(string name)
    {
        var address = GetProcAddress(GetModuleHandle("kernel32.dll"), name);
        if (address == IntPtr.Zero) throw new InvalidOperationException("Missing Windows API: " + name);
        return unchecked((uint)address.ToInt32());
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr GetModuleHandle(string name);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern IntPtr GetProcAddress(IntPtr module, string name);
}
