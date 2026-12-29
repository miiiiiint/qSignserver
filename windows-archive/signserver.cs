using System;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

class Program
{
    const long SIGN_OFFSET = 0x9C0C20;
    const int OUTPUT_SIZE = 0x300;

    // ============ Win32 API ============
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr LoadLibrary(string lpFileName);

    [DllImport("kernel32.dll")]
    static extern IntPtr GetModuleHandle(string lpModuleName);

    // sign 函数签名
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    delegate int SignDelegate(
        [MarshalAs(UnmanagedType.LPStr)] string cmd,
        IntPtr src,
        uint srcLen,
        ulong seq,
        IntPtr output
    );

    static void Main(string[] args)
    {
        int port = args.Length > 0 ? int.Parse(args[0]) : 8081;
        string dllPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "wrapper.node");

        Console.WriteLine($"[INFO] Loading {dllPath}");
        IntPtr hModule = LoadLibrary(dllPath);

        if (hModule == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            Console.WriteLine($"[FATAL] LoadLibrary failed, error={err}");
            return;
        }

        Console.WriteLine($"[INFO] Loaded @ 0x{hModule.ToInt64():X}");

        IntPtr signAddr = IntPtr.Add(hModule, (int)SIGN_OFFSET);
        Console.WriteLine($"[INFO] sign @ 0x{signAddr.ToInt64():X}");

        var sign = Marshal.GetDelegateForFunctionPointer<SignDelegate>(signAddr);

        // ============ HTTP 服务 ============
        var listener = new HttpListener();
        listener.Prefixes.Add($"http://localhost:{port}/");
        listener.Start();
        Console.WriteLine($"[INFO] Listening on :{port}");

        while (true)
        {
            var ctx = listener.GetContext();
            var req = ctx.Request;
            var res = ctx.Response;

            if (req.HttpMethod != "POST")
            {
                res.StatusCode = 404;
                WriteJson(res, new { error = "POST /sign" });
                continue;
            }

            try
            {
                string body;
                using (var reader = new StreamReader(req.InputStream, Encoding.UTF8))
                    body = reader.ReadToEnd();

                Console.WriteLine($"[INPUT] {body}");

                var doc = JsonDocument.Parse(body);
                var root = doc.RootElement;

                string cmd = root.GetProperty("cmd").GetString()!;
                ulong seq = root.TryGetProperty("seq", out var s) ? s.GetUInt64() : 0;

                byte[]? srcBuf = null;
                if (root.TryGetProperty("src", out var srcProp))
                {
                    string srcStr = srcProp.GetString() ?? "";
                    try { srcBuf = Convert.FromHexString(srcStr); }
                    catch { try { srcBuf = Convert.FromBase64String(srcStr); }
                    catch { srcBuf = Encoding.UTF8.GetBytes(srcStr); } }
                }

                Console.WriteLine($"[REQ] {cmd} seq={seq}");

                // 调用 sign
                byte[] output = new byte[OUTPUT_SIZE];
                GCHandle srcHandle = default;
                GCHandle outHandle = default;

                try
                {
                    IntPtr srcPtr = IntPtr.Zero;
                    if (srcBuf != null && srcBuf.Length > 0)
                    {
                        srcHandle = GCHandle.Alloc(srcBuf, GCHandleType.Pinned);
                        srcPtr = srcHandle.AddrOfPinnedObject();
                    }

                    outHandle = GCHandle.Alloc(output, GCHandleType.Pinned);
                    IntPtr outPtr = outHandle.AddrOfPinnedObject();

                    int ret = sign(cmd, srcPtr, (uint)(srcBuf?.Length ?? 0), seq, outPtr);
                    Console.WriteLine($"[RET] {ret}");
                }
                finally
                {
                    if (srcHandle.IsAllocated) srcHandle.Free();
                    if (outHandle.IsAllocated) outHandle.Free();
                }

                // 解析输出
                string token = ExtractSegment(output, 0x000);
                string extra = ExtractSegment(output, 0x100);
                string signSeg = ExtractSegment(output, 0x200);

                WriteJson(res, new
                {
                    value = new { token, extra, sign = signSeg }
                });
            }
            catch (Exception e)
            {
                Console.WriteLine($"[ERR] {e.Message}");
                res.StatusCode = 500;
                WriteJson(res, new { error = e.Message });
            }
        }
    }

    static string ExtractSegment(byte[] output, int offset)
    {
        int len = output[offset + 0xFF];
        if (len == 0) return "";
        return Convert.ToHexString(output, offset, len);
    }

    static void WriteJson(HttpListenerResponse res, object obj)
    {
        byte[] buf = JsonSerializer.SerializeToUtf8Bytes(obj);
        string jsonStr = Encoding.UTF8.GetString(buf);
        Console.WriteLine($"[OUTPUT] {jsonStr}");
        res.ContentType = "application/json";
        res.ContentLength64 = buf.Length;
        res.OutputStream.Write(buf, 0, buf.Length);
        res.Close();
    }
}