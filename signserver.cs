using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;

namespace SignServer;

sealed class SignResult
{
    public string sign { get; set; } = "";
    public string extra { get; set; } = "";
    public string token { get; set; } = "";
}

sealed class HybridCacheEntry
{
    public string[] x_b1 { get; set; } = Array.Empty<string>();
    public string x_b2_1 { get; set; } = "00000000";
    public string extra { get; set; } = "";
    public string token { get; set; } = "";
}

sealed class NativeSignProvider
{
    private const int OutputSize = 0x300;
    private readonly object _callLock = new();
    private readonly List<IntPtr> _handles = new();
    private readonly string _qqVersion;
    private readonly SignDelegate _sign;
    private readonly long _moduleBase;
    private readonly List<IntPtr> _contextRefs = new();
    private readonly List<IntPtr> _legacyRefs = new();
    private long _callCount;
    private double _totalNativeMs;

    public static readonly IReadOnlyDictionary<string, long> KnownOffsets =
        new Dictionary<string, long>
        {
            ["3.2.36-55123"] = 0x69225AC,
            ["3.2.27-47354"] = 0x56D81D1,
            ["3.2.19-39038"] = 0x5ADE220,
            ["3.2.18-36497"] = 0x59660D0
        };

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate long SignDelegate(IntPtr cmd, IntPtr src, uint srcLength, int seq, IntPtr output);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void RegisterHooksDelegate(IntPtr a, IntPtr b, IntPtr c);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void PublishContextDelegate(IntPtr context);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void VoidFunctionDelegate(IntPtr value);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int DlIterateCallback(IntPtr info, UIntPtr size, IntPtr data);

    [DllImport("libdl", EntryPoint = "dlopen", SetLastError = true)]
    private static extern IntPtr Dlopen(string fileName, int flags);
    [DllImport("libdl", EntryPoint = "dlclose")]
    private static extern int Dlclose(IntPtr handle);
    [DllImport("libdl", EntryPoint = "dlerror")]
    private static extern IntPtr Dlerror();
    [DllImport("libc", EntryPoint = "dl_iterate_phdr", CallingConvention = CallingConvention.Cdecl)]
    private static extern int DlIteratePhdr(DlIterateCallback callback, IntPtr data);
    [DllImport("libc", EntryPoint = "mprotect", SetLastError = true)]
    private static extern int Mprotect(IntPtr address, UIntPtr length, int protection);
    [DllImport("libc", EntryPoint = "memcpy")]
    private static extern IntPtr Memcpy(IntPtr destination, IntPtr source, UIntPtr length);

    public NativeSignProvider(string wrapperPath, long offset, string qqVersion = null)
    {
        if (!File.Exists(wrapperPath))
            throw new FileNotFoundException("wrapper.node not found", wrapperPath);
        _qqVersion = string.IsNullOrEmpty(qqVersion) ? VersionFromOffset(offset) : qqVersion;
        string wrapperDirectory = Path.GetDirectoryName(Path.GetFullPath(wrapperPath)) ?? ".";
        EnsureLibsymbols(wrapperDirectory);

        foreach (string library in GetPreloadLibraries(wrapperDirectory))
        {
            IntPtr handle = Dlopen(library, 2 | 0x100);
            if (handle != IntPtr.Zero)
            {
                _handles.Add(handle);
                Console.WriteLine($"[+] Preloaded: {library}");
            }
        }

        string originalDirectory = Directory.GetCurrentDirectory();
        try
        {
            Directory.SetCurrentDirectory(wrapperDirectory);
            IntPtr moduleHandle = Dlopen(wrapperPath, 1);
            if (moduleHandle == IntPtr.Zero)
            {
                IntPtr error = Dlerror();
                string message = error == IntPtr.Zero ? "unknown dlopen error" : Marshal.PtrToStringUTF8(error);
                throw new InvalidOperationException($"dlopen failed: {message}");
            }
            _handles.Add(moduleHandle);
        }
        finally
        {
            Directory.SetCurrentDirectory(originalDirectory);
        }

        long moduleBase = 0;
        DlIterateCallback callback = (info, size, data) =>
        {
            IntPtr namePointer = Marshal.ReadIntPtr(IntPtr.Add(info, IntPtr.Size));
            if (namePointer != IntPtr.Zero)
            {
                string name = Marshal.PtrToStringUTF8(namePointer) ?? "";
                if (name.Contains("wrapper.node", StringComparison.Ordinal))
                {
                    moduleBase = Marshal.ReadIntPtr(info).ToInt64();
                    return 1;
                }
            }
            return 0;
        };
        DlIteratePhdr(callback, IntPtr.Zero);
        GC.KeepAlive(callback);
        if (moduleBase == 0)
            throw new InvalidOperationException("Failed to find wrapper.node module base address");

        _moduleBase = moduleBase;
        IntPtr signAddress = IntPtr.Add(new IntPtr(moduleBase), checked((int)offset));
        _sign = Marshal.GetDelegateForFunctionPointer<SignDelegate>(signAddress);
        Console.WriteLine($"[+] Loaded wrapper.node: {wrapperPath}");
        Console.WriteLine($"[+] Module base: 0x{moduleBase:x}");
        Console.WriteLine($"[+] Sign function: 0x{signAddress.ToInt64():x} (base + 0x{offset:x})");
    }

    private static string VersionFromOffset(long offset)
    {
        foreach (KeyValuePair<string, long> pair in KnownOffsets)
            if (pair.Value == offset) return pair.Key;
        return "";
    }

    private static string[] GetPreloadLibraries(string wrapperDirectory)
    {
        string[] libraries =
        {
            "libgnutls.so.30", "libssl.so.3", "libcrypto.so.3", "libpsl.so.5",
            "libnghttp2.so.14", "libbrotlidec.so.1", "libzstd.so.1", "libldap.so",
            "liblber.so", "libcurl.so.4", "librtmp.so.1", "libssh2.so.4"
        };
        List<string> result = new(libraries);
        string symbols = Path.Combine(wrapperDirectory, "libsymbols.so");
        if (File.Exists(symbols)) result.Add(symbols);
        return result.ToArray();
    }

    private static void EnsureLibsymbols(string wrapperDirectory)
    {
        string output = Path.Combine(wrapperDirectory, "libsymbols.so");
        if (File.Exists(output)) return;
        string source = Path.Combine(wrapperDirectory, "libsymbols.c");
        File.WriteAllText(source, "void qq_magic_napi_register(void* p) { }\n");
        ProcessStartInfo start = new()
        {
            FileName = "/usr/bin/gcc",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        start.ArgumentList.Add("-std=c99");
        start.ArgumentList.Add("-shared");
        start.ArgumentList.Add("-fPIC");
        start.ArgumentList.Add("-o");
        start.ArgumentList.Add(output);
        start.ArgumentList.Add(source);
        using Process process = Process.Start(start);
        if (process == null) throw new InvalidOperationException("Failed to start gcc");
        process.WaitForExit();
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"Failed to build libsymbols.so: {process.StandardError.ReadToEnd()}");
        Console.WriteLine($"[+] Built {output}");
    }

    public SignResult Sign(string cmd, int seq, byte[] src)
    {
        byte[] cmdBytes = Encoding.UTF8.GetBytes(cmd);
        IntPtr cmdPtr = Marshal.AllocHGlobal(cmdBytes.Length + 1);
        IntPtr srcPtr = IntPtr.Zero;
        IntPtr outputPtr = Marshal.AllocHGlobal(OutputSize);
        byte[] output = new byte[OutputSize];
        Stopwatch stopwatch = Stopwatch.StartNew();
        try
        {
            Marshal.Copy(cmdBytes, 0, cmdPtr, cmdBytes.Length);
            Marshal.WriteByte(cmdPtr, cmdBytes.Length, 0);
            if (src.Length > 0)
            {
                srcPtr = Marshal.AllocHGlobal(src.Length);
                Marshal.Copy(src, 0, srcPtr, src.Length);
            }
            lock (_callLock)
            {
                _sign(cmdPtr, srcPtr, (uint)src.Length, seq, outputPtr);
                _callCount++;
            }
            Marshal.Copy(outputPtr, output, 0, OutputSize);
        }
        finally
        {
            stopwatch.Stop();
            lock (_callLock) _totalNativeMs += stopwatch.Elapsed.TotalMilliseconds;
            if (srcPtr != IntPtr.Zero) Marshal.FreeHGlobal(srcPtr);
            Marshal.FreeHGlobal(cmdPtr);
            Marshal.FreeHGlobal(outputPtr);
        }

        int tokenLength = output[0xFF];
        int extraLength = output[0x1FF];
        int signLength = output[0x2FF];
        return new SignResult
        {
            token = Convert.ToHexString(output, 0, Math.Min(tokenLength, 0x100)),
            extra = Convert.ToHexString(output, 0x100, Math.Min(extraLength, 0x100)),
            sign = Convert.ToHexString(output, 0x200, Math.Min(signLength, 0x100))
        };
    }

    public object Stats()
    {
        lock (_callLock)
        {
            return new
            {
                call_count = _callCount,
                avg_native_ms = Math.Round(_callCount == 0 ? 0 : _totalNativeMs / _callCount, 2),
                total_native_ms = Math.Round(_totalNativeMs, 2)
            };
        }
    }

    private IntPtr Address(long offset) => IntPtr.Add(new IntPtr(_moduleBase), checked((int)offset));

    public bool DisableFgesdkChecks()
    {
        if (_qqVersion != "3.2.36-55123") return false;
        bool changed = false;
        foreach (long offset in new[] { 0x6f512ccL, 0x6f523ecL, 0x6f55016L, 0x6f5612bL })
            changed |= Patch(offset, new byte[] { 0xc3 });
        changed |= Patch(0x6f33221, new byte[] { 0x31, 0xc0, 0x90, 0x90, 0x90 });
        return changed;
    }

    public bool InitSignContext(string qua)
    {
        if (_qqVersion != "3.2.36-55123") return false;
        try
        {
            RegisterHooksDelegate register =
                Marshal.GetDelegateForFunctionPointer<RegisterHooksDelegate>(Address(0x691d00b));
            PublishContextDelegate publish =
                Marshal.GetDelegateForFunctionPointer<PublishContextDelegate>(Address(0x691d691));
            register(Address(0x3590f90), Address(0x3591450), Address(0x3591660));
            string[] slots = { "0", "", qua, "0", "" };
            IntPtr array = Marshal.AllocHGlobal(IntPtr.Size * slots.Length);
            for (int i = 0; i < slots.Length; i++)
            {
                byte[] bytes = Encoding.UTF8.GetBytes(slots[i]);
                IntPtr slot = Marshal.AllocHGlobal(bytes.Length + 1);
                Marshal.Copy(bytes, 0, slot, bytes.Length);
                Marshal.WriteByte(slot, bytes.Length, 0);
                Marshal.WriteIntPtr(array, i * IntPtr.Size, slot);
                _contextRefs.Add(slot);
            }
            _contextRefs.Add(array);
            publish(array);
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[WARN] sign context bootstrap failed: {ex.Message}");
            return false;
        }
    }

    public bool EnableLegacyState(string qua)
    {
        if (!_qqVersion.StartsWith("3.2.26-", StringComparison.Ordinal)) return false;
        try
        {
            IntPtr obj = Address(0x7dc6528);
            VoidFunctionDelegate init =
                Marshal.GetDelegateForFunctionPointer<VoidFunctionDelegate>(Address(0x56ca5be));
            init(obj);
            byte[] quaBytes = Encoding.UTF8.GetBytes(qua);
            IntPtr quaBuffer = Marshal.AllocHGlobal(quaBytes.Length);
            Marshal.Copy(quaBytes, 0, quaBuffer, quaBytes.Length);
            IntPtr fields = Marshal.AllocHGlobal(24);
            Marshal.WriteIntPtr(fields, quaBuffer);
            Marshal.WriteIntPtr(fields, IntPtr.Size, new IntPtr(quaBytes.Length));
            Marshal.WriteIntPtr(fields, IntPtr.Size * 2, new IntPtr(quaBytes.Length));
            Memcpy(IntPtr.Add(obj, 0x40), fields, (UIntPtr)24);
            byte[] flags = Convert.FromHexString("01010000340b00000101010001000000");
            IntPtr flagBuffer = Marshal.AllocHGlobal(flags.Length);
            Marshal.Copy(flags, 0, flagBuffer, flags.Length);
            Memcpy(IntPtr.Add(obj, 0xa8), flagBuffer, (UIntPtr)flags.Length);
            _legacyRefs.Add(quaBuffer);
            _legacyRefs.Add(fields);
            _legacyRefs.Add(flagBuffer);
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[WARN] legacy client-info state failed: {ex.Message}");
            return false;
        }
    }

    private bool Patch(long offset, byte[] payload)
    {
        IntPtr address = Address(offset);
        IntPtr page = new(address.ToInt64() & ~0xFFF);
        IntPtr endPage = new((address.ToInt64() + payload.Length - 1) & ~0xFFF);
        ulong size = (ulong)(endPage.ToInt64() - page.ToInt64() + 0x1000);
        if (Mprotect(page, (UIntPtr)size, 7) != 0) return false;
        Marshal.Copy(payload, 0, address, payload.Length);
        Mprotect(page, (UIntPtr)size, 5);
        return true;
    }

    public static long? FindOffsetByPattern(string wrapperPath)
    {
        byte[] data = File.ReadAllBytes(wrapperPath);
        if (data.Length < 64 || data[0] != 0x7f || data[1] != 0x45 || data[2] != 0x4c || data[3] != 0x46)
            return null;
        ulong phoff = BitConverter.ToUInt64(data, 0x20);
        ushort phentsize = BitConverter.ToUInt16(data, 0x36);
        ushort phnum = BitConverter.ToUInt16(data, 0x38);
        ulong textDelta = 0, textStart = 0, textEnd = 0;
        for (int i = 0; i < phnum; i++)
        {
            long off = checked((long)(phoff + (ulong)(i * phentsize)));
            if (off + phentsize > data.Length) return null;
            uint type = BitConverter.ToUInt32(data, (int)off);
            if (type != 1) continue;
            uint flags = BitConverter.ToUInt32(data, (int)(off + 4));
            ulong fileOffset = BitConverter.ToUInt64(data, (int)(off + 8));
            ulong virtualAddress = BitConverter.ToUInt64(data, (int)(off + 16));
            ulong fileSize = BitConverter.ToUInt64(data, (int)(off + 32));
            if ((flags & 1) != 0)
            {
                textDelta = virtualAddress - fileOffset;
                textStart = fileOffset;
                textEnd = fileOffset + fileSize;
                break;
            }
        }
        if (textStart == 0) return null;
        byte[] pattern = Convert.FromHexString("29F24C8D4424");
        for (long index = (long)textStart; index + pattern.Length <= (long)textEnd; index++)
        {
            bool match = true;
            for (int i = 0; i < pattern.Length; i++)
                if (data[index + i] != pattern[i]) { match = false; break; }
            if (!match) continue;
            byte stackOffset = data[index + 6];
            if (stackOffset < 0x20 || stackOffset > 0x80) continue;
            long afterLea = index + 7;
            for (int j = 0; j < 8 && afterLea + j + 4 < data.Length; j++)
            {
                if (data[afterLea + j] != 0xe8) continue;
                int displacement = BitConverter.ToInt32(data, (int)(afterLea + j + 1));
                long callFile = afterLea + j;
                long callVirtual = callFile + (long)textDelta + 5 + displacement;
                long targetFile = callVirtual - (long)textDelta;
                if (targetFile >= 0 && targetFile + 8 < data.Length &&
                    data[targetFile] == 0x55 && data[targetFile + 1] == 0x41 &&
                    data[targetFile + 2] is 0x54 or 0x55 or 0x56 or 0x57)
                    return callVirtual;
                break;
            }
        }
        return null;
    }
}

static class PureCipher
{
    private static readonly uint[] RkB1 =
    {
        0x2cbb6ee6,0x1c2ba03e,0x81057e5e,0x2e55de86,0xf06e9f8e,0xa2f4a4de,0x92d0e737,0x15df8ce3,
        0x994d90f2,0x524a3a08,0x3344c2b1,0xbdda16f7,0xbc3981e5,0xb27df212,0xf8b350e6,0x8e23a4f2,
        0x230a16f8,0x0ccc3529,0x01bbd606,0x468f698e,0xd8c06923,0x03d8c454,0x2144b6c0,0x1333505c,
        0xc5eeb770,0x6abaa2bd,0xee06fb12,0xec5f6aa1,0x73362478,0x3271550c,0xe8eb0699,0x6d8bbf36
    };
    private static readonly uint[] RkB2 =
    {
        0x2cbb6ee6,0xced85f2e,0x53f6814e,0xfca62196,0xf06e9f8e,0x70075bce,0x40231827,0xc72c73f3,
        0x994d90f2,0x80b9c518,0xe1b73da1,0x6f29e9e7,0xbc3981e5,0x608e0d02,0x2a40aff6,0x5cd05be2,
        0x230a16f8,0xde3fca39,0xd3482916,0x947c969e,0xd8c06923,0xd12b3b44,0xf3b749d0,0xc1c0af4c,
        0xc5eeb770,0xb8495dad,0x3cf50402,0x3eac95b1,0x73362478,0xe082aa1c,0x3a18f989,0xbf784026
    };
    private static readonly Dictionary<int, uint> CB1 = new()
    {
        [32] = 0x35b21fcb, [33] = 0x4310dd6f, [34] = 0xe83ad9cc, [35] = 0x60c8dac1
    };
    private static readonly Dictionary<int, uint> CB2 = new()
    {
        [32] = 0xe741e0db, [33] = 0x4310dd6f, [34] = 0xe83ad9cc, [35] = 0x60c8dac1
    };
    private static byte[] _sbox = Array.Empty<byte>();

    public static void LoadSbox(string path)
    {
        _sbox = File.ReadAllBytes(path);
        if (_sbox.Length != 256)
            throw new InvalidDataException($"custom S-box must contain 256 bytes, got {_sbox.Length}");
    }
    private static uint Rotl(uint x, int n) => (x << n) | (x >> (32 - n));
    private static uint L(uint x) => x ^ Rotl(x, 2) ^ Rotl(x, 10) ^ Rotl(x, 18) ^ Rotl(x, 24);
    private static uint SboxWord(uint x)
    {
        byte b1 = (byte)((x >> 24) & 0xff), b0 = (byte)((x >> 16) & 0xff);
        byte b2 = (byte)((x >> 8) & 0xff), b3 = (byte)(x & 0xff);
        return ((uint)_sbox[b1] << 24) | ((uint)_sbox[b0] << 16) |
               ((uint)_sbox[b2] << 8) | _sbox[b3];
    }
    private static uint PermuteWord(uint w)
    {
        byte b0 = (byte)((w >> 24) & 0xff), b1 = (byte)((w >> 16) & 0xff);
        byte b2 = (byte)((w >> 8) & 0xff), b3 = (byte)(w & 0xff);
        return ((uint)b1 << 24) | ((uint)b0 << 16) | ((uint)b2 << 8) | b3;
    }
    private static uint[] CipherForward(uint[] init, uint[] rk)
    {
        uint[] x = new uint[36];
        Array.Copy(init, x, 4);
        for (int i = 0; i < 32; i++)
        {
            uint y = x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rk[i];
            x[i + 4] = x[i] ^ L(SboxWord(y));
        }
        return x;
    }
    private static uint[] CipherBackward(uint[] tail, uint[] rk)
    {
        uint[] x = new uint[36];
        x[32] = tail[0]; x[33] = tail[1]; x[34] = tail[2]; x[35] = tail[3];
        for (int i = 31; i >= 0; i--)
        {
            uint y = x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rk[i];
            x[i] = x[i + 4] ^ L(SboxWord(y));
        }
        return x;
    }
    private static byte[] EmitBlock(uint[] tail, Dictionary<int, uint> c)
    {
        byte[] output = new byte[16];
        int[] positions = { 34, 35, 32, 33 };
        int offset = 0;
        foreach (int idx in positions)
        {
            uint w = PermuteWord(tail[idx - 32] ^ c[idx]);
            output[offset++] = (byte)((w >> 24) & 0xff);
            output[offset++] = (byte)((w >> 16) & 0xff);
            output[offset++] = (byte)((w >> 8) & 0xff);
            output[offset++] = (byte)(w & 0xff);
        }
        return output;
    }
    public static (uint[] B1, uint[] B2) RecoverStates(byte[] sign)
    {
        if (sign.Length != 32) throw new ArgumentException("sign must be exactly 32 bytes");
        uint[] wB1 = ReadWords(sign, 0);
        uint[] xB1Tail =
        {
            wB1[2] ^ CB1[32], wB1[3] ^ CB1[33],
            wB1[0] ^ CB1[34], wB1[1] ^ CB1[35]
        };
        uint[] b1 = CipherBackward(xB1Tail, RkB1);
        uint[] wB2 = ReadWords(sign, 16);
        uint[] xB2Tail =
        {
            wB2[2] ^ CB2[32], wB2[3] ^ CB2[33],
            wB2[0] ^ CB2[34], wB2[1] ^ CB2[35]
        };
        uint[] b2 = CipherBackward(xB2Tail, RkB2);
        return (new[] { b1[0], b1[1], b1[2], b1[3] },
                new[] { b2[0], b2[1], b2[2], b2[3] });
    }
    private static uint[] ReadWords(byte[] sign, int offset)
    {
        uint[] words = new uint[4];
        for (int i = 0; i < 4; i++)
        {
            int p = offset + i * 4;
            uint word = ((uint)sign[p] << 24) | ((uint)sign[p + 1] << 16) |
                        ((uint)sign[p + 2] << 8) | sign[p + 3];
            words[i] = PermuteWord(word);
        }
        return words;
    }
    private static ushort CtrMix(uint ctr)
    {
        ushort c = (ushort)ctr;
        if (c == 0xffff) return 0xfffe;
        if ((c & 1) != 0) return (ushort)(c + 2);
        return c;
    }
    public static byte[] ComputeSign(uint[] xB1Init, uint xB2Nonce, uint ctr)
    {
        uint[] b1 = CipherForward(xB1Init, RkB1);
        uint ctrConst = 0x60C925C1 ^ ((uint)CtrMix(ctr) << 16);
        uint[] xB2Init =
        {
            b1[35] ^ ctrConst, xB2Nonce,
            b1[33] ^ CB1[33], b1[32] ^ CB1[32]
        };
        uint[] b2 = CipherForward(xB2Init, RkB2);
        byte[] result = new byte[32];
        Buffer.BlockCopy(EmitBlock(b1, CB1), 0, result, 0, 16);
        Buffer.BlockCopy(EmitBlock(b2, CB2), 0, result, 16, 16);
        return result;
    }
}

sealed class HybridSignProvider
{
    private readonly NativeSignProvider _native;
    private readonly string _cachePath;
    private readonly object _lock = new();
    private readonly Dictionary<string, HybridCacheEntry> _cache = new();
    private long _nativeCalls;
    private long _cacheHits;

    public HybridSignProvider(NativeSignProvider native, string cachePath)
    {
        _native = native;
        _cachePath = cachePath;
        if (!File.Exists(_cachePath)) return;
        try
        {
            Dictionary<string, HybridCacheEntry> loaded =
                JsonSerializer.Deserialize<Dictionary<string, HybridCacheEntry>>(File.ReadAllText(_cachePath));
            if (loaded != null)
                foreach (KeyValuePair<string, HybridCacheEntry> pair in loaded)
                    _cache[pair.Key] = pair.Value;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[WARN] Failed to load hybrid cache: {ex.Message}");
        }
    }

    public SignResult Sign(string cmd, int seq, byte[] src, uint ctr = 100)
    {
        string md5 = Convert.ToHexString(MD5.HashData(src)).ToLowerInvariant();
        string key = $"{cmd}|{md5}";
        lock (_lock)
        {
            if (_cache.TryGetValue(key, out HybridCacheEntry entry))
            {
                Interlocked.Increment(ref _cacheHits);
                uint[] xB1 = Array.ConvertAll(entry.x_b1,
                    value => uint.Parse(value, System.Globalization.NumberStyles.HexNumber));
                uint xB2 = uint.Parse(entry.x_b2_1, System.Globalization.NumberStyles.HexNumber);
                return new SignResult
                {
                    sign = Convert.ToHexString(PureCipher.ComputeSign(xB1, xB2, ctr)).ToUpperInvariant(),
                    extra = entry.extra,
                    token = entry.token
                };
            }
        }
        SignResult result = _native.Sign(cmd, seq, src);
        Interlocked.Increment(ref _nativeCalls);
        if (result.sign.Length / 2 == 32)
        {
            try
            {
                byte[] signBytes = Convert.FromHexString(result.sign);
                (uint[] b1, uint[] b2) = PureCipher.RecoverStates(signBytes);
                HybridCacheEntry entry = new()
                {
                    x_b1 = Array.ConvertAll(b1, value => value.ToString("x8")),
                    x_b2_1 = b2[1].ToString("x8"),
                    extra = result.extra,
                    token = result.token
                };
                lock (_lock) _cache[key] = entry;
                SaveCache();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[WARN] Failed to recover hybrid cache state: {ex.Message}");
            }
        }
        return result;
    }

    private void SaveCache()
    {
        try
        {
            Dictionary<string, HybridCacheEntry> snapshot;
            lock (_lock) snapshot = new Dictionary<string, HybridCacheEntry>(_cache);
            string temp = _cachePath + ".tmp";
            string directory = Path.GetDirectoryName(Path.GetFullPath(_cachePath)) ?? ".";
            Directory.CreateDirectory(directory);
            File.WriteAllText(temp, JsonSerializer.Serialize(snapshot));
            File.Move(temp, _cachePath, true);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[WARN] Failed to persist hybrid cache: {ex.Message}");
        }
    }

    public object Stats()
    {
        long nativeCalls = Interlocked.Read(ref _nativeCalls);
        long hits = Interlocked.Read(ref _cacheHits);
        int size;
        lock (_lock) size = _cache.Count;
        long total = nativeCalls + hits;
        return new
        {
            native_calls = nativeCalls,
            cache_hits = hits,
            cache_size = size,
            hit_rate = Math.Round(total == 0 ? 0 : (double)hits / total, 3)
        };
    }
    public NativeSignProvider Native => _native;
}

class Program
{
    private static long _startedTimestamp;
    private static readonly JsonSerializerOptions JsonOptions = new();

    static int Main(string[] args)
    {
        int port = 8080;
        string host = "0.0.0.0";
        string wrapper = "./wrapper.node";
        long? offset = null;
        bool hybrid = false, noAntiCheatPatch = false, skipSelfTest = false;
        string cachePath = "oracle_cache.json";
        string qqDirectory = null, qqVersion = null, qua = null;
        int? subAppId = null;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--port": port = int.Parse(args[++i]); break;
                case "--host": host = args[++i]; break;
                case "--wrapper": wrapper = args[++i]; break;
                case "--offset":
                    string value = args[++i];
                    offset = value.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                        ? Convert.ToInt64(value.Substring(2), 16)
                        : Convert.ToInt64(value, 16);
                    break;
                case "--qq-dir": qqDirectory = args[++i]; break;
                case "--version": qqVersion = args[++i]; break;
                case "--sub-appid": subAppId = int.Parse(args[++i]); break;
                case "--qua": qua = args[++i]; break;
                case "--hybrid": hybrid = true; break;
                case "--hybrid-cache": cachePath = args[++i]; break;
                case "--no-anticheat-patch": noAntiCheatPatch = true; break;
                case "--skip-self-test": skipSelfTest = true; break;
                default:
                    if (i == 0 && int.TryParse(args[i], out int positionalPort)) port = positionalPort;
                    break;
            }
        }

        try
        {
            wrapper = Path.GetFullPath(wrapper);
            if (!File.Exists(wrapper))
                throw new FileNotFoundException("wrapper.node not found", wrapper);
            List<string> dirs = new();
            if (!string.IsNullOrEmpty(qqDirectory)) dirs.Add(qqDirectory);
            dirs.Add(Path.GetDirectoryName(wrapper) ?? ".");
            dirs.Add("/opt/QQ");
            if (string.IsNullOrEmpty(qqVersion))
                foreach (string dir in dirs)
                {
                    qqVersion = ReadQqVersion(dir);
                    if (!string.IsNullOrEmpty(qqVersion)) break;
                }
            if (!subAppId.HasValue)
                foreach (string dir in dirs)
                {
                    int? appId = ReadQqAppId(dir);
                    if (appId.HasValue) { subAppId = appId; break; }
                }
            subAppId ??= 537404659;

            if (!offset.HasValue)
            {
                if (!string.IsNullOrEmpty(qqVersion) &&
                    NativeSignProvider.KnownOffsets.TryGetValue(qqVersion, out long knownOffset))
                    offset = knownOffset;
                else
                {
                    offset = NativeSignProvider.FindOffsetByPattern(wrapper);
                    if (!offset.HasValue)
                        throw new InvalidOperationException("could not auto-detect offset; specify --offset");
                }
            }

            NativeSignProvider native = new(wrapper, offset.Value, qqVersion);
            object provider = native;
            if (string.IsNullOrEmpty(qqVersion))
                foreach (KeyValuePair<string, long> pair in NativeSignProvider.KnownOffsets)
                    if (pair.Value == offset.Value) { qqVersion = pair.Key; break; }
            qqVersion ??= "3.2.36-55123";
            qua ??= $"V1_LNX_NQ_{qqVersion.Replace('-', '_')}_GW_B";

            if (native.EnableLegacyState(qua))
                Console.WriteLine("[INFO] legacy client-info state initialized");
            if (!noAntiCheatPatch)
            {
                if (native.DisableFgesdkChecks())
                    Console.WriteLine("[INFO] FGESDK anti-cheat checks disabled");
                if (native.InitSignContext(qua))
                    Console.WriteLine($"[INFO] sign-context bootstrap done inline (QUA={qua})");
            }

            int signLength = 0;
            if (!skipSelfTest)
            {
                SignResult test = native.Sign("wtlogin.login", 1, new byte[] { 0 });
                signLength = test.sign.Length / 2;
                if (signLength < 4)
                    throw new InvalidOperationException("Native self-test failed");
                Console.WriteLine($"[INFO] self-test ok: sign_len={signLength}B");
            }
            if (hybrid)
            {
                string sbox = Path.Combine(AppContext.BaseDirectory, "custom_sbox.bin");
                if (!File.Exists(sbox))
                    throw new FileNotFoundException("custom_sbox.bin not found", sbox);
                PureCipher.LoadSbox(sbox);
                provider = new HybridSignProvider(native, cachePath);
            }

            HttpListener listener = new();
            listener.Prefixes.Add($"http://{host}:{port}/");
            listener.Start();
            _startedTimestamp = Stopwatch.GetTimestamp();
            Console.WriteLine($"[INFO] starting sign server on {host}:{port}");
            while (listener.IsListening)
            {
                HttpListenerContext context = listener.GetContext();
                ThreadPool.QueueUserWorkItem(_ =>
                    Handle(context, provider, "Linux", qqVersion, subAppId.Value));
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[FATAL] {ex}");
            return 1;
        }
        return 0;
    }

    private static string ReadQqVersion(string qqDirectory)
    {
        if (string.IsNullOrEmpty(qqDirectory)) return null;
        foreach (string path in new[]
        {
            Path.Combine(qqDirectory, "resources", "app", "package.json"),
            Path.Combine(qqDirectory, "package.json")
        })
        {
            if (!File.Exists(path)) continue;
            try
            {
                using JsonDocument document = JsonDocument.Parse(File.ReadAllText(path));
                if (document.RootElement.TryGetProperty("version", out JsonElement version))
                    return version.GetString();
            }
            catch (Exception) { }
        }
        return null;
    }

    private static int? ReadQqAppId(string qqDirectory)
    {
        if (string.IsNullOrEmpty(qqDirectory)) return null;
        foreach (string appDirectory in new[]
        {
            Path.Combine(qqDirectory, "resources", "app"),
            qqDirectory
        })
        {
            string appIdPath = Path.Combine(appDirectory, "appid.txt");
            if (File.Exists(appIdPath) &&
                int.TryParse(File.ReadAllText(appIdPath).Trim(), out int appId) &&
                appId > 0)
                return appId;
            string majorPath = Path.Combine(appDirectory, "major.node");
            if (File.Exists(majorPath))
            {
                try
                {
                    Match match = Regex.Match(Encoding.UTF8.GetString(File.ReadAllBytes(majorPath)), @"QQAppId/(\d+)");
                    if (match.Success && int.TryParse(match.Groups[1].Value, out int majorAppId) && majorAppId > 0)
                        return majorAppId;
                }
                catch (Exception) { }
            }
            string packagePath = Path.Combine(appDirectory, "package.json");
            if (File.Exists(packagePath))
            {
                try
                {
                    using JsonDocument document = JsonDocument.Parse(File.ReadAllText(packagePath));
                    if (document.RootElement.TryGetProperty("appid", out JsonElement appIds) &&
                        appIds.TryGetProperty("linux", out JsonElement linuxAppId) &&
                        linuxAppId.TryGetInt32(out int packageAppId) &&
                        packageAppId > 0)
                        return packageAppId;
                }
                catch (Exception) { }
            }
        }
        return null;
    }

    private static void Handle(HttpListenerContext context, object provider,
        string platform, string version, int subAppId)
    {
        HttpListenerRequest request = context.Request;
        HttpListenerResponse response = context.Response;
        try
        {
            Uri uri = new("http://localhost" + request.RawUrl);
            string path = uri.AbsolutePath;
            if (request.HttpMethod == "GET")
            {
                if (path is "/appinfo" or "/api/sign/appinfo")
                {
                    WriteAppInfo(response, platform, version, subAppId);
                    return;
                }
                if (path is "/health" or "/healthz")
                {
                    double uptime = Stopwatch.GetElapsedTime(_startedTimestamp).TotalSeconds;
                    WriteJson(response, new
                    {
                        status = "ok",
                        uptime_seconds = Math.Round(uptime, 1),
                        platform,
                        version
                    });
                    return;
                }
                if (path is "/stats" or "/metrics")
                {
                    double uptime = Stopwatch.GetElapsedTime(_startedTimestamp).TotalSeconds;
                    object stats = provider switch
                    {
                        HybridSignProvider hybrid => new
                        {
                            hybrid = hybrid.Stats(),
                            native = hybrid.Native.Stats()
                        },
                        NativeSignProvider native => native.Stats(),
                        _ => new { }
                    };
                    WriteJson(response, new
                    {
                        uptime_seconds = Math.Round(uptime, 1),
                        provider = stats
                    });
                    return;
                }
                Dictionary<string, string> query = ParseQuery(uri.Query);
                using JsonDocument document =
                    JsonDocument.Parse(JsonSerializer.Serialize(query));
                HandleSign(response, document.RootElement, path, provider, platform, version);
                return;
            }
            if (request.HttpMethod == "POST")
            {
                using StreamReader reader = new(request.InputStream, request.ContentEncoding);
                string body = reader.ReadToEnd();
                using JsonDocument document = string.IsNullOrWhiteSpace(body)
                    ? JsonDocument.Parse("{}")
                    : JsonDocument.Parse(body);
                HandleSign(response, document.RootElement, path, provider, platform, version);
                return;
            }
            response.StatusCode = 404;
            WriteJson(response, new { error = "POST /sign" });
        }
        catch (JsonException)
        {
            response.StatusCode = 400;
            WriteJson(response, new { error = "invalid JSON body" });
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[ERR] {ex}");
            response.StatusCode = 500;
            WriteJson(response, new { error = ex.Message });
        }
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        Dictionary<string, string> values = new(StringComparer.OrdinalIgnoreCase);
        foreach (string item in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            string[] pair = item.Split('=', 2);
            string key = Uri.UnescapeDataString(pair[0]);
            string value = pair.Length > 1
                ? Uri.UnescapeDataString(pair[1].Replace("+", " "))
                : "";
            values[key] = value;
        }
        return values;
    }

    private static void HandleSign(HttpListenerResponse response, JsonElement parameters,
        string path, object provider, string platform, string version)
    {
        bool isSecSign = path.Contains("sec-sign", StringComparison.OrdinalIgnoreCase)
            || parameters.TryGetProperty("command", out _)
            || parameters.TryGetProperty("body", out _);
        string cmd = "";
        if (parameters.TryGetProperty("cmd", out JsonElement cmdElement))
            cmd = cmdElement.GetString() ?? "";
        if (cmd.Length == 0 && parameters.TryGetProperty("command", out JsonElement commandElement))
            cmd = commandElement.GetString() ?? "";
        if (cmd.Length == 0)
        {
            response.StatusCode = 400;
            WriteJson(response, new { error = "missing cmd" });
            return;
        }
        int seq = 0;
        if (parameters.TryGetProperty("seq", out JsonElement seqElement) &&
            !seqElement.TryGetInt32(out seq))
        {
            response.StatusCode = 400;
            WriteJson(response, new { error = "seq must be int" });
            return;
        }
        string srcHex = "";
        if (parameters.TryGetProperty("src", out JsonElement srcElement))
            srcHex = srcElement.GetString() ?? "";
        else if (parameters.TryGetProperty("body", out JsonElement bodyElement))
            srcHex = bodyElement.GetString() ?? "";
        byte[] src;
        try
        {
            src = srcHex.Length == 0 ? Array.Empty<byte>() : Convert.FromHexString(srcHex);
        }
        catch (FormatException)
        {
            response.StatusCode = 400;
            WriteJson(response, new { error = "invalid hex in src" });
            return;
        }
        SignResult result = provider switch
        {
            HybridSignProvider hybrid => hybrid.Sign(cmd, seq, src),
            NativeSignProvider native => native.Sign(cmd, seq, src),
            _ => throw new InvalidOperationException("Invalid sign provider")
        };
        if (isSecSign)
        {
            WriteJson(response, new
            {
                code = 0,
                message = "",
                platform,
                version,
                value = new
                {
                    sec_sign = result.sign,
                    sec_extra = result.extra,
                    sec_token = result.token
                }
            });
            return;
        }
        WriteJson(response, new
        {
            platform,
            version,
            value = result
        });
    }

    private static void WriteAppInfo(HttpListenerResponse response, string platform,
        string version, int subAppId)
    {
        Match match = Regex.Match(version, @"^(\d+(?:\.\d+)+)-(\d+)$");
        int appClientVersion = match.Success ? int.Parse(match.Groups[2].Value) : 0;
        string qua = match.Success
            ? $"V1_LNX_NQ_{match.Groups[1].Value}_{match.Groups[2].Value}_GW_B"
            : "";
        WriteJson(response, new
        {
            Os = "Linux",
            Kernel = "Linux",
            VendorOs = "linux",
            CurrentVersion = version,
            Qua = qua,
            MiscBitmap = 32764,
            PTVersion = "2.0.0",
            SsoVersion = 19,
            PackageName = "com.tencent.qq",
            WtLoginSdk = "nt.wtlogin.0.0.1",
            AppId = 1600001615,
            SubAppId = subAppId,
            AppIdQrCode = subAppId,
            AppClientVersion = appClientVersion,
            MainSigMap = 169742560,
            SubSigMap = 0,
            NTLoginType = 1,
            platform,
            version
        });
    }

    private static void WriteJson(HttpListenerResponse response, object value)
    {
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(value, JsonOptions);
        response.StatusCode = 200;
        response.ContentType = "application/json";
        response.ContentLength64 = body.Length;
        response.OutputStream.Write(body, 0, body.Length);
        response.Close();
    }
}