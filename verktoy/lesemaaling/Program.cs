// Midlertidig målestokk: hva koster det å liste og åpne filer på NTFS fra .NET Framework 4.8 (samme som AISkanner.exe)?
// Bare lesing. Kjøres i en egen GitHub-jobb og slettes før merge.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

static unsafe class Lesemaaling
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FINNDATA
    {
        public uint Attr, C1, C2, A1, A2, W1, W2, StorHoy, StorLav, R0, R1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Navn;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string Kort;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr FindFirstFileExW(string sti, int niva, out FINNDATA data, int sok, IntPtr filter, int flagg);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool FindNextFileW(IntPtr h, out FINNDATA data);
    [DllImport("kernel32.dll")] static extern bool FindClose(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string sti, uint tilgang, uint deling, IntPtr sik, uint opprett, uint flagg, IntPtr mal);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(SafeFileHandle h, byte* buf, int n, out int lest, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int klasse, byte* buf, int n);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint kode, byte* inn, int innN, byte* ut, int utN, out int lest, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFilePointerEx(SafeFileHandle h, long avstand, out long ny, uint fra);

    static readonly IntPtr Ugyldig = new IntPtr(-1);
    const uint GENERIC_READ = 0x80000000, FILE_READ_ATTRIBUTES = 0x80, FILE_LIST_DIRECTORY = 1, OPEN_EXISTING = 3, BACKUP = 0x02000000;
    const uint Lenke = 0x400, Mappe = 0x10;
    static readonly StringBuilder Ut = new StringBuilder();

    static void Skriv(string s) { Console.WriteLine(s); Ut.AppendLine(s); }

    static int Main(string[] args)
    {
        ThreadPool.SetMinThreads(128, 128);
        var rotter = args.Length > 1 ? args.Skip(1).ToArray() : new[] { @"C:\Program Files", @"C:\hostedtoolcache\windows" };
        var utfil = args.Length > 0 ? args[0] : "lesemaaling.md";
        Skriv($"# Lesemåling NTFS (.NET Framework {Environment.Version}, {Environment.ProcessorCount} kjerner, {(Environment.Is64BitProcess ? "x64" : "x86")})");
        Skriv("");
        Skriv("## Liste filer (samme filer, warm cache: én oppvarmingsrunde først)");
        Skriv("| Rot | Metode | Filer | Mapper | GB | ms |");
        Skriv("|---|---|---:|---:|---:|---:|");
        var store = new List<string>(); var sma = new List<string>();
        foreach (var rot in rotter.Where(Directory.Exists))
        {
            EnumEx(rot, true, true, store, sma);   // oppvarming + samler filer til åpnetesten
            var metoder = new (string, Func<(long, long, long)>)[]
            {
                ("DirectoryInfo.GetFiles+GetDirectories (Plattform.Filer i dag)", () => DotnetToPass(rot)),
                ("DirectoryInfo.EnumerateFileSystemInfos (Gaa i dag)", () => DotnetEnPass(rot)),
                ("FindFirstFileExW standard, liten buffer", () => EnumEx(rot, false, false)),
                ("FindFirstFileExW Basic + LARGE_FETCH", () => EnumEx(rot, true, true)),
                ("GetFileInformationByHandleEx FileFullDirectoryInfo 64 KB", () => EnumHandle(rot, 64 * 1024)),
                ("FindFirstFileExW Basic + LARGE_FETCH, 8 tråder", () => EnumParallell(rot, 8)),
            };
            for (int runde = 0; runde < 2; runde++)
                foreach (var (navn, m) in runde == 0 ? metoder.AsEnumerable() : metoder.Reverse())
                {
                    var sw = Stopwatch.StartNew();
                    var (f, d, b) = m();
                    Skriv($"| {rot} | {navn} (runde {runde + 1}) | {f} | {d} | {b / 1e9:0.00} | {sw.ElapsedMilliseconds} |");
                }
        }

        Skriv("");
        Skriv("## Hele C: fra NTFS selv (administrator)");
        if (Environment.GetEnvironmentVariable("LM_NTFS") == "1")
        {
        try { Usn(rotter); } catch (Exception e) { Skriv($"USN: feil {e.GetType().Name}: {e.Message}"); }
        try { Mft(rotter); } catch (Exception e) { Skriv($"MFT: feil {e.GetType().Name}: {e.Message}"); }
        }

        Skriv("");
        Skriv("## Åpne og lese de første 4 KB (hver rad bruker filer ingen andre rader har rørt)");
        Skriv("| Filer | Metode | Antall | ms | ms per fil |");
        Skriv("|---|---|---:|---:|---:|");
        var r = new Random(1);
        store = store.OrderBy(_ => r.Next()).ToList();
        sma = sma.OrderBy(_ => r.Next()).ToList();
        foreach (var (hva, liste) in new[] { ("≥ 1 MB", store), ("≤ 8 KB", sma) })
        {
            const int Bit = 400;
            int neste = 0;
            List<string> Ta() { var x = liste.Skip(neste).Take(Bit).ToList(); neste += Bit; return x; }
            var tester = new (string, Action<List<string>>)[]
            {
                ("FileStream 4 KB buffer, én og én", l => l.ForEach(LesFs)),
                ("CreateFile + ReadFile, én og én", l => l.ForEach(LesApi)),
                ("CreateFile bare attributter (ingen data), én og én", l => l.ForEach(BareAttr)),
                ("CreateFile + ReadFile, 4 samtidig", l => Parallell(l, 4)),
                ("CreateFile + ReadFile, 8 samtidig", l => Parallell(l, 8)),
                ("CreateFile + ReadFile, 16 samtidig", l => Parallell(l, 16)),
                ("CreateFile + ReadFile, 32 samtidig", l => Parallell(l, 32)),
                ("CreateFile + ReadFile, 64 samtidig", l => Parallell(l, 64)),
                ("Uten filcache (rett fra disken), én og én", l => l.ForEach(LesRaa)),
                ("Uten filcache (rett fra disken), 8 samtidig", l => Parallel.ForEach(l, new ParallelOptions { MaxDegreeOfParallelism = 8 }, LesRaa)),
                ("Uten filcache (rett fra disken), 32 samtidig", l => Parallel.ForEach(l, new ParallelOptions { MaxDegreeOfParallelism = 32 }, LesRaa)),
            };
            List<string> forste = null;
            foreach (var (navn, t) in tester)
            {
                var l = Ta();
                if (l.Count == 0) break;
                forste ??= l;
                var sw = Stopwatch.StartNew();
                t(l);
                Skriv($"| {hva} | {navn} | {l.Count} | {sw.ElapsedMilliseconds} | {sw.Elapsed.TotalMilliseconds / l.Count:0.000} |");
            }
            if (forste != null)
            {
                var sw = Stopwatch.StartNew();
                forste.ForEach(LesApi);
                Skriv($"| {hva} | Samme filer en gang til (cache og antivirus har sett dem), én og én | {forste.Count} | {sw.ElapsedMilliseconds} | {sw.Elapsed.TotalMilliseconds / forste.Count:0.000} |");
            }
        }
        File.WriteAllText(utfil, Ut.ToString());
        return 0;
    }

    // ---------- Liste ----------

    static (long, long, long) DotnetToPass(string rot)
    {
        long f = 0, d = 0, b = 0;
        var ko = new Stack<DirectoryInfo>(); ko.Push(new DirectoryInfo(rot));
        while (ko.Count > 0)
        {
            var m = ko.Pop();
            FileInfo[] filer; DirectoryInfo[] under;
            try { filer = m.GetFiles("*"); } catch { filer = new FileInfo[0]; }
            try { under = m.GetDirectories(); d++; } catch { under = new DirectoryInfo[0]; }
            foreach (var x in filer) if ((x.Attributes & FileAttributes.ReparsePoint) == 0) { f++; b += x.Length; }
            foreach (var u in under) if ((u.Attributes & FileAttributes.ReparsePoint) == 0) ko.Push(u);
        }
        return (f, d, b);
    }

    static (long, long, long) DotnetEnPass(string rot)
    {
        long f = 0, d = 0, b = 0;
        var ko = new Stack<DirectoryInfo>(); ko.Push(new DirectoryInfo(rot));
        while (ko.Count > 0)
        {
            var m = ko.Pop();
            try
            {
                foreach (var e in m.EnumerateFileSystemInfos())
                {
                    if ((e.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    if (e is DirectoryInfo u) ko.Push(u); else { f++; b += ((FileInfo)e).Length; }
                }
                d++;
            }
            catch { }
        }
        return (f, d, b);
    }

    static (long, long, long) EnumEx(string rot, bool basic, bool stor, List<string> store = null, List<string> sma = null)
    {
        long f = 0, d = 0, b = 0;
        var ko = new Stack<string>(); ko.Push(rot);
        while (ko.Count > 0)
        {
            var m = ko.Pop();
            var (ff, bb) = EnMappe(m, basic, stor, ko.Push, store, sma);
            if (ff >= 0) { d++; f += ff; b += bb; }
        }
        return (f, d, b);
    }

    static (long, long) EnMappe(string m, bool basic, bool stor, Action<string> under, List<string> store = null, List<string> sma = null)
    {
        var h = FindFirstFileExW(m + "\\*", basic ? 1 : 0, out var w, 0, IntPtr.Zero, stor ? 2 : 0);
        if (h == Ugyldig) return (-1, 0);
        long f = 0, b = 0;
        try
        {
            do
            {
                var n = w.Navn;
                if (n == "." || n == ".." || (w.Attr & Lenke) != 0) continue;
                if ((w.Attr & Mappe) != 0) { under(m + "\\" + n); continue; }
                long lengde = ((long)w.StorHoy << 32) | w.StorLav;
                f++; b += lengde;
                if (store != null && lengde >= 1 << 20 && store.Count < 20000) store.Add(m + "\\" + n);
                if (sma != null && lengde > 0 && lengde <= 8192 && sma.Count < 20000) sma.Add(m + "\\" + n);
            } while (FindNextFileW(h, out w));
        }
        finally { FindClose(h); }
        return (f, b);
    }

    static (long, long, long) EnumHandle(string rot, int buf)
    {
        long f = 0, d = 0, b = 0;
        var ko = new Stack<string>(); ko.Push(rot);
        var buffer = new byte[buf];
        fixed (byte* p = buffer)
            while (ko.Count > 0)
            {
                var m = ko.Pop();
                using var h = CreateFileW(m, FILE_LIST_DIRECTORY, 7, IntPtr.Zero, OPEN_EXISTING, BACKUP, IntPtr.Zero);
                if (h.IsInvalid) continue;
                d++;
                while (GetFileInformationByHandleEx(h, 14, p, buf))
                {
                    int i = 0;
                    while (true)
                    {
                        int nesteOff = *(int*)(p + i);
                        uint attr = *(uint*)(p + i + 56);
                        int nl = *(int*)(p + i + 60);
                        var n = new string((char*)(p + i + 68), 0, nl / 2);
                        if (n != "." && n != ".." && (attr & Lenke) == 0)
                        {
                            if ((attr & Mappe) != 0) ko.Push(m + "\\" + n);
                            else { f++; b += *(long*)(p + i + 40); }
                        }
                        if (nesteOff == 0) break;
                        i += nesteOff;
                    }
                }
            }
        return (f, d, b);
    }

    static (long, long, long) EnumParallell(string rot, int n)
    {
        long f = 0, d = 0, b = 0;
        int igjen = 1;
        var ko = new BlockingCollection<string>(new ConcurrentStack<string>());
        ko.Add(rot);
        void Legg(string s) { Interlocked.Increment(ref igjen); ko.Add(s); }
        Task.WaitAll(Enumerable.Range(0, n).Select(_ => Task.Factory.StartNew(() =>
        {
            foreach (var m in ko.GetConsumingEnumerable())
                try
                {
                    var (ff, bb) = EnMappe(m, true, true, Legg);
                    if (ff >= 0) { Interlocked.Increment(ref d); Interlocked.Add(ref f, ff); Interlocked.Add(ref b, bb); }
                }
                finally { if (Interlocked.Decrement(ref igjen) == 0) ko.CompleteAdding(); }
        }, TaskCreationOptions.LongRunning)).ToArray());
        return (f, d, b);
    }

    // ---------- USN (FSCTL_ENUM_USN_DATA) ----------

    static void Usn(string[] rotter)
    {
        var sw = Stopwatch.StartNew();
        using var v = CreateFileW(@"\\.\C:", GENERIC_READ, 3, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (v.IsInvalid) { Skriv($"USN: kunne ikke åpne volumet (feil {Marshal.GetLastWin32Error()})"); return; }
        var forelder = new Dictionary<ulong, ulong>(); var navn = new Dictionary<ulong, string>(); var attr = new Dictionary<ulong, uint>();
        var inn = new byte[24]; var ut = new byte[1 << 20];
        long poster = 0;
        fixed (byte* pi = inn) fixed (byte* po = ut)
        {
            *(long*)(pi + 16) = long.MaxValue;
            while (true)
            {
                if (!DeviceIoControl(v, 0x000900B3, pi, 24, po, ut.Length, out int n, IntPtr.Zero))
                {
                    int e = Marshal.GetLastWin32Error();
                    if (e != 38) Skriv($"USN: stoppet med feil {e}");
                    break;
                }
                *(long*)pi = *(long*)po;
                for (int i = 8; i + 60 <= n;)
                {
                    int len = *(int*)(po + i);
                    if (len <= 0) break;
                    ulong frn = *(ulong*)(po + i + 8), par = *(ulong*)(po + i + 16);
                    uint a = *(uint*)(po + i + 52);
                    int nl = *(ushort*)(po + i + 56), no = *(ushort*)(po + i + 58);
                    forelder[frn] = par; navn[frn] = new string((char*)(po + i + no), 0, nl / 2); attr[frn] = a;
                    poster++;
                    i += len;
                }
            }
        }
        var lest = sw.ElapsedMilliseconds;
        // Bygg fulle stier for alle filer (det skanneren trenger) og tell filene under hver rot
        var stier = new Dictionary<ulong, string>();
        string Sti(ulong frn)
        {
            if (stier.TryGetValue(frn, out var s)) return s;
            var kjede = new List<ulong>();
            var x = frn;
            while (!stier.ContainsKey(x) && forelder.TryGetValue(x, out var p) && p != x && kjede.Count < 512) { kjede.Add(x); x = p; }
            var basis = stier.TryGetValue(x, out var bs) ? bs : "C:";
            for (int k = kjede.Count - 1; k >= 0; k--) { basis = basis + "\\" + navn[kjede[k]]; stier[kjede[k]] = basis; }
            return basis;
        }
        var telling = rotter.ToDictionary(r => r, _ => 0L);
        long filer = 0;
        foreach (var kv in attr)
        {
            if ((kv.Value & Mappe) != 0) continue;
            filer++;
            var s = Sti(kv.Key);
            foreach (var r in rotter) if (s.StartsWith(r + "\\", StringComparison.OrdinalIgnoreCase)) telling[r]++;
        }
        Skriv($"USN (FSCTL_ENUM_USN_DATA): {poster} poster ({filer} filer) lest på {lest} ms, alle stier bygget på {sw.ElapsedMilliseconds - lest} ms (totalt {sw.ElapsedMilliseconds} ms). Ingen filstørrelser. Filer per rot: {string.Join(", ", telling.Select(t => $"{t.Key} {t.Value}"))}");
    }

    // ---------- MFT lest rått ($MFT via FSCTL_GET_NTFS_VOLUME_DATA) ----------

    static void Mft(string[] rotter)
    {
        var sw = Stopwatch.StartNew();
        using var v = CreateFileW(@"\\.\C:", GENERIC_READ, 3, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (v.IsInvalid) { Skriv($"MFT: kunne ikke åpne volumet (feil {Marshal.GetLastWin32Error()})"); return; }
        var vd = new byte[256];
        int klynge, postStr; long mftStart, mftLengde;
        fixed (byte* p = vd)
        {
            if (!DeviceIoControl(v, 0x00090064, null, 0, p, vd.Length, out _, IntPtr.Zero)) { Skriv($"MFT: FSCTL_GET_NTFS_VOLUME_DATA feilet ({Marshal.GetLastWin32Error()})"); return; }
            klynge = *(int*)(p + 44); postStr = *(int*)(p + 48); mftLengde = *(long*)(p + 56); mftStart = *(long*)(p + 64);
        }
        using var fs = new FileStream(v, FileAccess.Read, 1);
        // Post 0 er $MFT selv; dens $DATA-løp sier hvor resten av MFT ligger
        var post0 = new byte[Math.Max(postStr, klynge)];
        fs.Position = mftStart * klynge; fs.Read(post0, 0, post0.Length);
        if (!Fiks(post0, 0, postStr)) { Skriv("MFT: post 0 er ugyldig"); return; }
        var lop = new List<(long Lcn, long Antall)>();
        fixed (byte* p = post0)
        {
            int a = *(ushort*)(p + 20);
            while (a + 16 < postStr && *(uint*)(p + a) != 0xFFFFFFFF)
            {
                int alen = *(int*)(p + a + 4);
                if (alen <= 0) break;
                if (*(uint*)(p + a) == 0x80 && p[a + 8] == 1)
                {
                    int r = a + *(ushort*)(p + a + 32); long lcn = 0;
                    while (r < a + alen && p[r] != 0)
                    {
                        int ln = p[r] & 0xF, on = p[r] >> 4; r++;
                        long antall = 0; for (int k = 0; k < ln; k++) antall |= (long)p[r + k] << (8 * k);
                        long off = 0; for (int k = 0; k < on; k++) off |= (long)p[r + ln + k] << (8 * k);
                        if (on > 0 && (p[r + ln + on - 1] & 0x80) != 0) off -= 1L << (8 * on);
                        r += ln + on; lcn += off;
                        lop.Add((lcn, antall));
                    }
                    break;
                }
                a += alen;
            }
        }
        long totalPoster = mftLengde / postStr, iBruk = 0, filer = 0, bytesSum = 0, postNr = 0;
        var forelder = new long[totalPoster]; var navn = new string[totalPoster]; var flagg = new byte[totalPoster];
        var buf = new byte[4 << 20];
        long lestBytes = 0;
        long lesMs = 0, tolkMs = 0;
        foreach (var (lcn, antall) in lop)
        {
            long igjen = antall * klynge; fs.Position = lcn * klynge;
            while (igjen > 0 && postNr < totalPoster)
            {
                var t0 = sw.ElapsedMilliseconds;
                int n = (int)Math.Min(buf.Length, igjen); int got = 0;
                while (got < n) { int x = fs.Read(buf, got, n - got); if (x <= 0) break; got += x; }
                igjen -= n; lestBytes += got;
                var t1 = sw.ElapsedMilliseconds; lesMs += t1 - t0;
                fixed (byte* p = buf)
                    for (int o = 0; o + postStr <= got && postNr < totalPoster; o += postStr, postNr++)
                    {
                        if (*(uint*)(p + o) != 0x454C4946 || (*(ushort*)(p + o + 22) & 1) == 0 || *(long*)(p + o + 32) != 0) continue;
                        if (!Fiks(buf, o, postStr)) continue;
                        iBruk++;
                        bool erMappe = (*(ushort*)(p + o + 22) & 2) != 0;
                        int a = o + *(ushort*)(p + o + 20); long storrelse = 0; string beste = null; int besteNs = 9; long par = 0;
                        while (a + 16 < o + postStr && *(uint*)(p + a) != 0xFFFFFFFF)
                        {
                            int alen = *(int*)(p + a + 4); uint type = *(uint*)(p + a);
                            if (alen <= 0 || a + alen > o + postStr) break;
                            if (type == 0x30 && p[a + 8] == 0)
                            {
                                int vo = a + *(ushort*)(p + a + 20); int ns = p[vo + 65];
                                if (ns != 2 && (beste == null || ns < besteNs)) { besteNs = ns; par = *(long*)(p + vo) & 0xFFFFFFFFFFFF; beste = new string((char*)(p + vo + 66), 0, p[vo + 64]); }
                            }
                            else if (type == 0x80 && p[a + 9] == 0)
                                storrelse = p[a + 8] == 0 ? *(uint*)(p + a + 16) : *(long*)(p + a + 16) == 0 ? *(long*)(p + a + 48) : storrelse;
                            a += alen;
                        }
                        forelder[postNr] = par; navn[postNr] = beste; flagg[postNr] = (byte)(erMappe ? 2 : 1);
                        if (!erMappe) { filer++; bytesSum += storrelse; }
                    }
                tolkMs += sw.ElapsedMilliseconds - t1;
            }
        }
        var tolket = sw.ElapsedMilliseconds;
        var stier = new string[totalPoster]; stier[5] = "C:";
        string Sti(long nr)
        {
            var kjede = new List<long>();
            while (nr >= 0 && nr < totalPoster && stier[nr] == null && kjede.Count < 512) { kjede.Add(nr); nr = forelder[nr]; }
            var basis = nr >= 0 && nr < totalPoster && stier[nr] != null ? stier[nr] : "?";
            for (int k = kjede.Count - 1; k >= 0; k--) { basis = basis + "\\" + navn[kjede[k]]; stier[kjede[k]] = basis; }
            return basis;
        }
        var telling = rotter.ToDictionary(r => r, _ => 0L);
        for (long i = 0; i < totalPoster; i++)
        {
            if (flagg[i] != 1 || navn[i] == null) continue;
            var s = Sti(i);
            foreach (var r in rotter) if (s.StartsWith(r + "\\", StringComparison.OrdinalIgnoreCase)) telling[r]++;
        }
        Skriv($"MFT rått: {lestBytes / 1e6:0} MB i {lop.Count} løp, {iBruk} poster i bruk ({filer} filer, {bytesSum / 1e9:0.0} GB), lest {lesMs} ms + tolket {tolkMs} ms, stier {sw.ElapsedMilliseconds - tolket} ms (totalt {sw.ElapsedMilliseconds} ms). Filer per rot: {string.Join(", ", telling.Select(t => $"{t.Key} {t.Value}"))}");
    }

    /// <summary>Oppdateringssekvensen (fixup): de to siste bytene i hver sektor byttes tilbake. Usann hvis posten er ødelagt.</summary>
    static bool Fiks(byte[] b, int o, int lengde)
    {
        int usa = BitConverter.ToUInt16(b, o + 4), antall = BitConverter.ToUInt16(b, o + 6);
        if (usa + antall * 2 > lengde || antall < 2) return false;
        for (int i = 1; i < antall; i++)
        {
            int slutt = o + i * 512 - 2;
            if (slutt + 2 > o + lengde) return false;
            if (b[slutt] != b[o + usa] || b[slutt + 1] != b[o + usa + 1]) return false;
            b[slutt] = b[o + usa + i * 2]; b[slutt + 1] = b[o + usa + i * 2 + 1];
        }
        return true;
    }

    // ---------- Åpne ----------

    static readonly ThreadLocal<byte[]> Buf = new ThreadLocal<byte[]>(() => new byte[4096]);

    static void LesFs(string s)
    {
        try { using var f = new FileStream(s, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096); f.Read(Buf.Value, 0, 4096); } catch { }
    }

    static void LesApi(string s)
    {
        using var h = CreateFileW(s, GENERIC_READ, 7, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h.IsInvalid) return;
        fixed (byte* p = Buf.Value) ReadFile(h, p, 4096, out _, IntPtr.Zero);
    }

    static readonly ThreadLocal<IntPtr> Justert = new ThreadLocal<IntPtr>(() => new IntPtr((Marshal.AllocHGlobal(8192).ToInt64() + 4095) & ~4095L));

    static void LesRaa(string s)
    {
        using var h = CreateFileW(s, GENERIC_READ, 7, IntPtr.Zero, OPEN_EXISTING, 0x20000000, IntPtr.Zero);
        if (h.IsInvalid) return;
        ReadFile(h, (byte*)Justert.Value, 4096, out _, IntPtr.Zero);
    }

    static void BareAttr(string s)
    {
        using var h = CreateFileW(s, FILE_READ_ATTRIBUTES, 7, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h.IsInvalid) return;
        fixed (byte* p = Buf.Value) GetFileInformationByHandleEx(h, 1, p, 24);
    }

    static void Parallell(List<string> l, int n) =>
        Parallel.ForEach(l, new ParallelOptions { MaxDegreeOfParallelism = n }, LesApi);
}
