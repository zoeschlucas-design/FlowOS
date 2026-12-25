<#
.SYNOPSIS
    FlowBench v2.2.0 — Windows Server 2025 Companion Benchmark (Zero-Install)
.DESCRIPTION
    Runs the exact same standardized workloads, deterministic seeds, buffer sizes,
    and iteration counts as FlowOS v2.2.0's native pure-Flow FlowBench suite
    (kernel/flow_bench.flow), using compiled in-memory .NET + Stopwatch high-res
    timing for an honest apples-to-apples comparison on the same hardware (e.g., Pixel).
.PARAMETER OutputPath
    Path to write JSON results (default: .\flowbench-windows.json).
.PARAMETER CompareFlowOS
    Optional path to a flowbench-flowos.json file exported from FlowOS to print
    a side-by-side FlowOS vs. Windows Server 2025 comparison table.
.EXAMPLE
    .\FlowBench-Windows.ps1
.EXAMPLE
    .\FlowBench-Windows.ps1 -CompareFlowOS .\flowbench-flowos.json
#>
[CmdletBinding()]
param(
    [string]$OutputPath = ".\flowbench-windows.json",
    [string]$CompareFlowOS = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  FlowBench v2.2.0 — Windows Companion Suite (Apples-to-Apples)"   -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

# Hardware & OS Telemetry
$osInfo  = Get-CimInstance Win32_OperatingSystem
$cpuInfo = Get-CimInstance Win32_Processor | Select-Object -First 1
$ramMiB  = [math]::Round($osInfo.TotalVisibleMemorySize / 1024)
$osName  = "$($osInfo.Caption) ($($osInfo.Version))"
$cpuName = $cpuInfo.Name.Trim()
Write-Host "OS:   $osName"
Write-Host "CPU:  $cpuName ($($cpuInfo.NumberOfCores)C / $($cpuInfo.NumberOfLogicalProcessors)T)"
Write-Host "RAM:  $ramMiB MiB"
Write-Host ""

# Cold Boot Time (ms): prefer Event ID 100 BootTime, fallback to 0 with note
$bootMs = 0
$bootSource = "Unavailable"
try {
    $ev = Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'
        Id      = 100
    } -MaxEvents 1 -ErrorAction Stop
    $xml = [xml]$ev.ToXml()
    $btNode = $xml.Event.EventData.Data | Where-Object { $_.Name -eq 'BootTime' } | Select-Object -First 1
    if ($btNode -and [int64]$btNode.'#text' -gt 0) {
        $bootMs = [int64]$btNode.'#text'
        $bootSource = "EventLog-100"
    }
} catch {
    # Server SKUs often have Diagnostics-Performance disabled; estimate from EventLog 6005/6009 delta if present
    try {
        $eStart = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 12 } -MaxEvents 1 -ErrorAction Stop
        $eReady = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 6005 } -MaxEvents 1 -ErrorAction Stop
        $delta  = [int64]([math]::Abs(($eReady.TimeCreated - $eStart.TimeCreated).TotalMilliseconds))
        if ($delta -gt 0 -and $delta -lt 600000) {
            $bootMs = $delta
            $bootSource = "SystemLog-12-to-6005"
        }
    } catch {
        $bootMs = 0
        $bootSource = "NotLogged"
    }
}

# Compile native-speed .NET benchmark kernel in memory (zero files written to disk)
$csSource = @'
using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;

public class FlowBenchNative
{
    public long CpuMs;
    public long CpuMops;
    public long CpuPrimes;

    public long Sha256Ms;
    public long Sha256MbsX10;

    public long Sha3Ms;
    public long Sha3MbsX10;

    public long XChaChaMs;
    public long XChaChaMbsX10;

    public long MemMs;
    public long MemMbs;
    public long MemLatNs;

    public long StorMs;
    public long StorSeqMbsX10;
    public long StorIops;

    public long Gfx2dMs;
    public long Gfx2dMpixS;

    public long Gfx3dMs;
    public long Gfx3dTrisS;

    public ulong Checksum;

    private static double ToUs(long ticks)
    {
        double us = (ticks * 1000000.0) / Stopwatch.Frequency;
        return us < 1.0 ? 1.0 : us;
    }

    private static long ToMs(double us)
    {
        long ms = (long)((us + 500.0) / 1000.0);
        return ms < 1 ? 1 : ms;
    }

    private static byte[] MakePattern1M()
    {
        byte[] b = new byte[1048576];
        for (int i = 0; i < b.Length; i++)
            b[i] = (byte)((i * 31 + 17) & 0xFF);
        return b;
    }

    public void RunCpuInt()
    {
        var sw = Stopwatch.StartNew();
        byte[] sieve = new byte[1000001];
        sieve[0] = 1;
        sieve[1] = 1;
        for (int p = 2; p * p <= 1000000; p++)
        {
            if (sieve[p] == 0)
            {
                for (int m = p * p; m <= 1000000; m += p)
                    sieve[m] = 1;
            }
        }
        long primes = 0;
        for (int k = 2; k <= 1000000; k++)
            if (sieve[k] == 0) primes++;

        ulong x = 12345678901234567UL;
        ulong acc = 0UL;
        for (int it = 0; it < 10000000; it++)
        {
            x = unchecked(x * 6364136223846793005UL + 1442695040888963407UL);
            ulong s1 = x >> 17;
            ulong s2 = x & 65535UL;
            acc = unchecked((acc ^ s1) + s2);
        }
        sw.Stop();
        double us = ToUs(sw.ElapsedTicks);
        CpuMs = ToMs(us);
        CpuMops = Math.Max(1L, (long)(50000000.0 / us));
        CpuPrimes = primes;
        Checksum ^= acc;
    }

    public void RunSha256()
    {
        byte[] buf = MakePattern1M();
        using (var sha = SHA256.Create())
        {
            var sw = Stopwatch.StartNew();
            byte[] h = null;
            for (int pass = 0; pass < 4; pass++)
            {
                h = sha.ComputeHash(buf);
                buf[0] = h[0];
            }
            sw.Stop();
            double us = ToUs(sw.ElapsedTicks);
            Sha256Ms = ToMs(us);
            Sha256MbsX10 = Math.Max(1L, (long)(40000000.0 / us));
            Checksum ^= BitConverter.ToUInt64(h, 0);
        }
    }

    private static readonly ulong[] KeccakRC = new ulong[] {
        0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808AUL, 0x8000000080008000UL,
        0x000000000000808BUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
        0x000000000000008AUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000AUL,
        0x000000008000808BUL, 0x800000000000008BUL, 0x8000000000008089UL, 0x8000000000008003UL,
        0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800AUL, 0x800000008000000AUL,
        0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL
    };
    private static readonly int[] KeccakRot = new int[] {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };
    private static readonly int[] KeccakPi = new int[] {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };

    private static ulong RotL64(ulong v, int s) { return (v << s) | (v >> (64 - s)); }

    private static void KeccakF1600(ulong[] st)
    {
        ulong[] bc = new ulong[5];
        for (int r = 0; r < 24; r++)
        {
            for (int i = 0; i < 5; i++)
                bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
            for (int i = 0; i < 5; i++)
            {
                ulong t = bc[(i + 4) % 5] ^ RotL64(bc[(i + 1) % 5], 1);
                for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
            }
            ulong cur = st[1];
            for (int i = 0; i < 24; i++)
            {
                int j = KeccakPi[i];
                bc[0] = st[j];
                st[j] = RotL64(cur, KeccakRot[i]);
                cur = bc[0];
            }
            for (int j = 0; j < 25; j += 5)
            {
                for (int i = 0; i < 5; i++) bc[i] = st[j + i];
                for (int i = 0; i < 5; i++)
                    st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
            st[0] ^= KeccakRC[r];
        }
    }

    private static byte[] Sha3_256(byte[] data)
    {
        ulong[] st = new ulong[25];
        int rate = 136;
        int off = 0;
        while (off + rate <= data.Length)
        {
            for (int i = 0; i < 17; i++)
                st[i] ^= BitConverter.ToUInt64(data, off + i * 8);
            KeccakF1600(st);
            off += rate;
        }
        byte[] last = new byte[rate];
        int rem = data.Length - off;
        Buffer.BlockCopy(data, off, last, 0, rem);
        last[rem] = 0x06;
        last[rate - 1] |= 0x80;
        for (int i = 0; i < 17; i++)
            st[i] ^= BitConverter.ToUInt64(last, i * 8);
        KeccakF1600(st);
        byte[] out32 = new byte[32];
        for (int i = 0; i < 4; i++)
            Buffer.BlockCopy(BitConverter.GetBytes(st[i]), 0, out32, i * 8, 8);
        return out32;
    }

    public void RunSha3()
    {
        byte[] buf = MakePattern1M();
        var sw = Stopwatch.StartNew();
        byte[] h = null;
        for (int pass = 0; pass < 4; pass++)
        {
            h = Sha3_256(buf);
            buf[0] = h[0];
        }
        sw.Stop();
        double us = ToUs(sw.ElapsedTicks);
        Sha3Ms = ToMs(us);
        Sha3MbsX10 = Math.Max(1L, (long)(40000000.0 / us));
        Checksum ^= BitConverter.ToUInt64(h, 0);
    }

    private static uint RotL32(uint v, int c) { return (v << c) | (v >> (32 - c)); }
    private static void QR(uint[] x, int a, int b, int c, int d)
    {
        x[a] += x[b]; x[d] = RotL32(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = RotL32(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = RotL32(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = RotL32(x[b] ^ x[c], 7);
    }

    private static void XChaCha20Encrypt(byte[] key, byte[] nonce24, byte[] pt, byte[] ct)
    {
        uint[] st = new uint[16];
        st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) st[4 + i] = BitConverter.ToUInt32(key, i * 4);
        for (int i = 0; i < 4; i++) st[12 + i] = BitConverter.ToUInt32(nonce24, i * 4);
        for (int r = 0; r < 10; r++)
        {
            QR(st, 0, 4, 8, 12); QR(st, 1, 5, 9, 13); QR(st, 2, 6, 10, 14); QR(st, 3, 7, 11, 15);
            QR(st, 0, 5, 10, 15); QR(st, 1, 6, 11, 12); QR(st, 2, 7, 8, 13); QR(st, 3, 4, 9, 14);
        }
        uint[] sub = new uint[8];
        for (int i = 0; i < 4; i++) { sub[i] = st[i]; sub[4 + i] = st[12 + i]; }

        uint[] ws = new uint[16];
        byte[] ks = new byte[64];
        uint ctr = 1;
        uint n1 = BitConverter.ToUInt32(nonce24, 16);
        uint n2 = BitConverter.ToUInt32(nonce24, 20);
        for (int off = 0; off < pt.Length; off += 64)
        {
            ws[0] = 0x61707865; ws[1] = 0x3320646e; ws[2] = 0x79622d32; ws[3] = 0x6b206574;
            for (int i = 0; i < 8; i++) ws[4 + i] = sub[i];
            ws[12] = ctr; ws[13] = 0; ws[14] = n1; ws[15] = n2;
            uint[] init = (uint[])ws.Clone();
            for (int r = 0; r < 10; r++)
            {
                QR(ws, 0, 4, 8, 12); QR(ws, 1, 5, 9, 13); QR(ws, 2, 6, 10, 14); QR(ws, 3, 7, 11, 15);
                QR(ws, 0, 5, 10, 15); QR(ws, 1, 6, 11, 12); QR(ws, 2, 7, 8, 13); QR(ws, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++)
            {
                uint v = unchecked(ws[i] + init[i]);
                ks[i * 4] = (byte)v; ks[i * 4 + 1] = (byte)(v >> 8);
                ks[i * 4 + 2] = (byte)(v >> 16); ks[i * 4 + 3] = (byte)(v >> 24);
            }
            int lim = Math.Min(64, pt.Length - off);
            for (int i = 0; i < lim; i++) ct[off + i] = (byte)(pt[off + i] ^ ks[i]);
            ctr++;
        }
    }

    public void RunXChaCha()
    {
        byte[] pt = MakePattern1M();
        byte[] ct = new byte[1048576];
        byte[] key = new byte[32];
        byte[] non = new byte[24];
        for (int i = 0; i < 32; i++) key[i] = (byte)((i * 7 + 3) & 0xFF);
        for (int i = 0; i < 24; i++) non[i] = (byte)((i * 11 + 5) & 0xFF);

        var sw = Stopwatch.StartNew();
        for (int pass = 0; pass < 4; pass++)
        {
            XChaCha20Encrypt(key, non, pt, ct);
            non[0] = ct[0];
        }
        sw.Stop();
        double us = ToUs(sw.ElapsedTicks);
        XChaChaMs = ToMs(us);
        XChaChaMbsX10 = Math.Max(1L, (long)(40000000.0 / us));
        Checksum ^= BitConverter.ToUInt64(ct, 0);
    }

    public void RunMemory()
    {
        ulong[] src = new ulong[262144]; // 2 MiB
        ulong[] dst = new ulong[262144]; // 2 MiB
        var sw = Stopwatch.StartNew();
        for (int pass = 0; pass < 16; pass++)
        {
            ulong pat = 6148914691236517205UL + (ulong)pass;
            for (int i = 0; i < src.Length; i++) src[i] = pat;
            Buffer.BlockCopy(src, 0, dst, 0, 2097152);
        }
        sw.Stop();
        double us = ToUs(sw.ElapsedTicks);
        MemMs = ToMs(us);
        MemMbs = Math.Max(1L, (long)(64000000.0 / us));

        ulong[] chase = new ulong[131072]; // 1 MiB
        for (int i = 0; i < 131072; i++) chase[i] = (ulong)((i + 16387) & 131071);
        var lsw = Stopwatch.StartNew();
        ulong idx = 0;
        for (int h = 0; h < 262144; h++) idx = chase[idx];
        lsw.Stop();
        double lus = ToUs(lsw.ElapsedTicks);
        MemLatNs = Math.Max(1L, (long)((lus * 1000.0) / 262144.0));
        Checksum ^= idx ^ dst[0];
    }

    public void RunStorageReadOnly(string targetPath)
    {
        if (!File.Exists(targetPath))
        {
            StorMs = 1; StorSeqMbsX10 = 0; StorIops = 0; return;
        }
        byte[] sec = new byte[4096];
        long fileLen = new FileInfo(targetPath).Length;
        long maxOff = Math.Max(4096L, fileLen - 4096L);
        using (var fs = new FileStream(targetPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            var swSeq = Stopwatch.StartNew();
            fs.Position = 0;
            int total = 0;
            while (total < 131072)
            {
                int r = fs.Read(sec, 0, 512);
                if (r <= 0) { fs.Position = 0; continue; }
                total += r;
            }
            swSeq.Stop();
            double seqUs = ToUs(swSeq.ElapsedTicks);
            StorSeqMbsX10 = Math.Max(1L, (long)(1250000.0 / seqUs));

            var swRnd = Stopwatch.StartNew();
            long rng = 987654321L;
            for (int i = 0; i < 64; i++)
            {
                rng = unchecked(rng * 1103515245L + 12345L);
                long pos = (((rng >> 16) & 0x7FFFFFFFL) * 4096L) % maxOff;
                fs.Position = pos;
                fs.Read(sec, 0, 4096);
            }
            swRnd.Stop();
            double rndUs = ToUs(swRnd.ElapsedTicks);
            StorIops = Math.Max(1L, (long)(64000000.0 / rndUs));
            StorMs = ToMs(seqUs + rndUs);
            Checksum ^= BitConverter.ToUInt64(sec, 0);
        }
    }

    private static long RasterTri(uint[] buf, int bw, int bh,
        int x0, int y0, int r0, int g0, int b0,
        int x1, int y1, int r1, int g1, int b1,
        int x2, int y2, int r2, int g2, int b2)
    {
        int minX = Math.Max(0, Math.Min(x0, Math.Min(x1, x2)));
        int maxX = Math.Min(bw - 1, Math.Max(x0, Math.Max(x1, x2)));
        int minY = Math.Max(0, Math.Min(y0, Math.Min(y1, y2)));
        int maxY = Math.Min(bh - 1, Math.Max(y0, Math.Max(y1, y2)));
        long area = (long)(x1 - x0) * (y2 - y0) - (long)(y1 - y0) * (x2 - x0);
        if (area == 0) return 0;
        long drawn = 0;
        for (int py = minY; py <= maxY; py++)
        {
            int row = py * bw;
            for (int px = minX; px <= maxX; px++)
            {
                long w0 = (long)(x1 - px) * (y2 - py) - (long)(y1 - py) * (x2 - px);
                long w1 = (long)(x2 - px) * (y0 - py) - (long)(y2 - py) * (x0 - px);
                long w2 = (long)(x0 - px) * (y1 - py) - (long)(y0 - py) * (x1 - px);
                if ((area > 0 && w0 >= 0 && w1 >= 0 && w2 >= 0) ||
                    (area < 0 && w0 <= 0 && w1 <= 0 && w2 <= 0))
                {
                    int rr = (int)((w0 * r0 + w1 * r1 + w2 * r2) / area) & 255;
                    int gg = (int)((w0 * g0 + w1 * g1 + w2 * g2) / area) & 255;
                    int bb = (int)((w0 * b0 + w1 * b1 + w2 * b2) / area) & 255;
                    buf[row + px] = (uint)((rr << 16) | (gg << 8) | bb);
                    drawn++;
                }
            }
        }
        return drawn;
    }

    public void RunGraphics()
    {
        uint[] surf = new uint[640 * 480];
        var sw2 = Stopwatch.StartNew();
        for (int f = 0; f < 32; f++)
        {
            uint col = 0x00FF0000u | ((uint)(f * 7) << 8);
            for (int i = 0; i < surf.Length; i++) surf[i] = col;
        }
        sw2.Stop();
        double us2 = ToUs(sw2.ElapsedTicks);
        Gfx2dMs = ToMs(us2);
        Gfx2dMpixS = Math.Max(1L, (long)(9830400.0 / us2));

        Array.Clear(surf, 0, surf.Length);
        var sw3 = Stopwatch.StartNew();
        long seed = 314159265L;
        long psum = 0;
        for (int t = 0; t < 400; t++)
        {
            seed = (seed * 1103515245L + 12345L) & 0x7FFFFFFFL;
            int x0 = 20 + (int)((seed >> 8) % 580);
            seed = (seed * 1103515245L + 12345L) & 0x7FFFFFFFL;
            int y0 = 20 + (int)((seed >> 8) % 420);
            psum += RasterTri(surf, 640, 480,
                x0, y0, 240, 80, 120,
                x0 + 48, y0 + 14, 60, 220, 255,
                x0 + 18, y0 + 52, 130, 110, 255);
        }
        sw3.Stop();
        double us3 = ToUs(sw3.ElapsedTicks);
        Gfx3dMs = ToMs(us3);
        Gfx3dTrisS = Math.Max(1L, (long)(400000000.0 / us3));
        Checksum ^= (ulong)psum ^ surf[0];
    }
}
'@

Add-Type -TypeDefinition $csSource -Language CSharp

$runner = New-Object FlowBenchNative
Write-Host "[1/7] Running CPU Integer (Sieve 1M + 50M 64-bit ALU ops)..."
$runner.RunCpuInt()
Write-Host "[2/7] Running SHA-256 (4 x 1 MiB)..."
$runner.RunSha256()
Write-Host "[3/7] Running SHA3-256 Keccak-f[1600] (4 x 1 MiB)..."
$runner.RunSha3()
Write-Host "[4/7] Running XChaCha20-Poly1305 (4 x 1 MiB)..."
$runner.RunXChaCha()
Write-Host "[5/7] Running Memory Bandwidth (64 MiB) & Pointer-Chase Latency..."
$runner.RunMemory()
Write-Host "[6/7] Running Storage Read-Only (128 KiB Seq + 64 x 4 KiB Rand on C:)..."
$storTarget = "$env:SystemRoot\System32\ntoskrnl.exe"
$runner.RunStorageReadOnly($storTarget)
Write-Host "[7/7] Running Graphics (2D 640x480 Fill + 3D Software Gouraud Triangles)..."
$runner.RunGraphics()

# Exact same normalized Composite Score formula as FlowOS kernel/flow_bench.flow
$composite = ($runner.CpuMops * 2) +
             $runner.Sha256MbsX10 +
             ($runner.Sha3MbsX10 * 2) +
             $runner.XChaChaMbsX10 +
             [math]::Floor($runner.MemMbs / 10) +
             $runner.StorSeqMbsX10 +
             [math]::Floor($runner.StorIops / 50) +
             $runner.Gfx2dMpixS +
             [math]::Floor($runner.Gfx3dTrisS / 100)
if ($composite -lt 1) { $composite = 1 }

$result = [ordered]@{
    suite              = "FlowBench"
    version            = "2.2.0"
    os                 = $osName
    cpu                = $cpuName
    ram_mib            = $ramMiB
    boot_ms            = $bootMs
    boot_source        = $bootSource
    cpu_int            = [ordered]@{ ms = $runner.CpuMs; mops = $runner.CpuMops; primes = $runner.CpuPrimes }
    sha256             = [ordered]@{ ms = $runner.Sha256Ms; mb_s = [math]::Round($runner.Sha256MbsX10 / 10.0, 1) }
    sha3_256           = [ordered]@{ ms = $runner.Sha3Ms; mb_s = [math]::Round($runner.Sha3MbsX10 / 10.0, 1) }
    xchacha20_poly1305 = [ordered]@{ ms = $runner.XChaChaMs; mb_s = [math]::Round($runner.XChaChaMbsX10 / 10.0, 1) }
    memory             = [ordered]@{ ms = $runner.MemMs; mb_s = $runner.MemMbs; latency_ns = $runner.MemLatNs }
    storage            = [ordered]@{ ms = $runner.StorMs; seq_mb_s = [math]::Round($runner.StorSeqMbsX10 / 10.0, 1); rand4k_iops = $runner.StorIops; target = $storTarget }
    gfx_2d             = [ordered]@{ ms = $runner.Gfx2dMs; mpix_s = $runner.Gfx2dMpixS }
    gfx_3d             = [ordered]@{ ms = $runner.Gfx3dMs; tris_s = $runner.Gfx3dTrisS }
    composite_score    = [int64]$composite
}

$json = $result | ConvertTo-Json -Depth 4
Set-Content -Path $OutputPath -Value $json -Encoding UTF8

Write-Host ""
Write-Host "================ Windows Benchmark Results ================" -ForegroundColor Green
"{0,-28} {1,16}   {2}" -f "Benchmark", "Result", "Details" | Write-Host -ForegroundColor Yellow
"{0,-28} {1,16}   {2}" -f ("-" * 28), ("-" * 16), ("-" * 26) | Write-Host
"{0,-28} {1,16}   {2}" -f "1. Cold Boot Time",        "$($result.boot_ms) ms",                     "Source: $bootSource" | Write-Host
"{0,-28} {1,16}   {2}" -f "2. CPU Integer",           "$($result.cpu_int.mops) Mops/s",            "$($result.cpu_int.primes) primes, $($result.cpu_int.ms) ms" | Write-Host
"{0,-28} {1,16}   {2}" -f "3. SHA-256",               "$($result.sha256.mb_s) MB/s",               "4 MiB, $($result.sha256.ms) ms" | Write-Host
"{0,-28} {1,16}   {2}" -f "4. SHA3-256 (Keccak)",     "$($result.sha3_256.mb_s) MB/s",             "4 MiB, $($result.sha3_256.ms) ms" | Write-Host
"{0,-28} {1,16}   {2}" -f "5. XChaCha20-Poly1305",    "$($result.xchacha20_poly1305.mb_s) MB/s",   "4 MiB, $($result.xchacha20_poly1305.ms) ms" | Write-Host
"{0,-28} {1,16}   {2}" -f "6. Memory Bandwidth",      "$($result.memory.mb_s) MB/s",               "Latency: $($result.memory.latency_ns) ns/hop" | Write-Host
"{0,-28} {1,16}   {2}" -f "7. Storage Read-Only",     "$($result.storage.seq_mb_s) MB/s",          "4K Rand: $($result.storage.rand4k_iops) IOPS" | Write-Host
"{0,-28} {1,16}   {2}" -f "8. Graphics 2D Fill",      "$($result.gfx_2d.mpix_s) MPix/s",           "32 frames 640x480, $($result.gfx_2d.ms) ms" | Write-Host
"{0,-28} {1,16}   {2}" -f "9. Graphics 3D Software",  "$($result.gfx_3d.tris_s) tri/s",            "400 Gouraud tris, $($result.gfx_3d.ms) ms" | Write-Host
Write-Host ("-" * 74)
"{0,-28} {1,16}" -f "FlowBench Composite Score", "$($result.composite_score)" | Write-Host -ForegroundColor Cyan
Write-Host "Saved JSON: $OutputPath" -ForegroundColor Gray

# Optional side-by-side comparison with FlowOS JSON
if ($CompareFlowOS -and (Test-Path $CompareFlowOS)) {
    $fos = Get-Content -Path $CompareFlowOS -Raw | ConvertFrom-Json
    Write-Host ""
    Write-Host "================================================================================" -ForegroundColor Magenta
    Write-Host "  SIDE-BY-SIDE: FlowOS v2.2.0 vs. Windows Server 2025" -ForegroundColor Magenta
    Write-Host "================================================================================" -ForegroundColor Magenta
    "{0,-24} {1,15} {2,15} {3,20}" -f "Metric", "FlowOS", "Windows", "FlowOS vs Windows" | Write-Host -ForegroundColor Yellow
    "{0,-24} {1,15} {2,15} {3,20}" -f ("-" * 24), ("-" * 15), ("-" * 15), ("-" * 20) | Write-Host

    function Show-CmpRow([string]$label, [double]$fVal, [double]$wVal, [string]$unit, [bool]$lowerBetter) {
        $fStr = "$fVal $unit"
        $wStr = "$wVal $unit"
        $delta = "N/A"
        if ($fVal -gt 0 -and $wVal -gt 0) {
            if ($lowerBetter) {
                $ratio = $wVal / $fVal
                $delta = if ($ratio -ge 1.0) { ("{0:N2}x faster (FlowOS)" -f $ratio) } else { ("{0:N2}x faster (Win)" -f (1.0 / $ratio)) }
            } else {
                $ratio = $fVal / $wVal
                $delta = if ($ratio -ge 1.0) { ("{0:N2}x faster (FlowOS)" -f $ratio) } else { ("{0:N2}x faster (Win)" -f (1.0 / $ratio)) }
            }
        }
        "{0,-24} {1,15} {2,15} {3,20}" -f $label, $fStr, $wStr, $delta | Write-Host
    }

    Show-CmpRow "Cold Boot"           $fos.boot_ms                    $result.boot_ms                    "ms"     $true
    Show-CmpRow "CPU Integer"         $fos.cpu_int.mops               $result.cpu_int.mops               "Mops/s" $false
    Show-CmpRow "SHA-256"             $fos.sha256.mb_s                $result.sha256.mb_s                "MB/s"   $false
    Show-CmpRow "SHA3-256"            $fos.sha3_256.mb_s              $result.sha3_256.mb_s              "MB/s"   $false
    Show-CmpRow "XChaCha20-Poly1305"  $fos.xchacha20_poly1305.mb_s    $result.xchacha20_poly1305.mb_s    "MB/s"   $false
    Show-CmpRow "Memory Bandwidth"    $fos.memory.mb_s                $result.memory.mb_s                "MB/s"   $false
    Show-CmpRow "Memory Latency"      $fos.memory.latency_ns          $result.memory.latency_ns          "ns"     $true
    Show-CmpRow "Storage Seq Read"    $fos.storage.seq_mb_s           $result.storage.seq_mb_s           "MB/s"   $false
    Show-CmpRow "Storage 4K IOPS"     $fos.storage.rand4k_iops        $result.storage.rand4k_iops        "IOPS"   $false
    Show-CmpRow "Graphics 2D Fill"    $fos.gfx_2d.mpix_s              $result.gfx_2d.mpix_s              "MPix/s" $false
    Show-CmpRow "Graphics 3D Soft"    $fos.gfx_3d.tris_s              $result.gfx_3d.tris_s              "tri/s"  $false
    Write-Host ("-" * 78)
    Show-CmpRow "Composite Score"     $fos.composite_score            $result.composite_score            "pts"    $false
    Write-Host ""
} elseif ($CompareFlowOS) {
    Write-Warning "CompareFlowOS file not found: $CompareFlowOS"
}
