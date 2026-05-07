using AirOSDiscovery.Models;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Text.RegularExpressions;

namespace AirOSDiscovery.Services;

public class AirosScanner : IAirosScanner
{
    private static readonly Regex AirosSessionCookie = new(@"AIROS_SESSIONID=[a-z0-9]{32}", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private readonly ILogger<AirosScanner> _logger;

    public AirosScanner(ILogger<AirosScanner> logger)
    {
        _logger = logger;
    }

    public async Task<ScanReport> ScanAsync(string cidr, ScanOptions options, IProgress<(int done, int total, string? ip)>? progress, CancellationToken ct)
    {
        var (network, prefix) = ParseCidr(cidr);
        var ips = EnumerateHosts(network, prefix).ToList();
        var total = ips.Count;

        _logger.LogInformation("Starting scan {Network} {Prefix} for {total} IP", network, prefix, total);

        var report = new ScanReport(
            ScanId: DateTimeOffset.Now.ToString("o"),
            Cidr: cidr,
            StartedAt: DateTimeOffset.Now,
            EndedAt: null,
            Options: options,
            Hosts: new List<HostReport>(capacity: total)
        );

        var sem = new SemaphoreSlim(options.MaxConcurrency);
        int done = 0;

        var tasks = ips.Select(async ip =>
        {
            await sem.WaitAsync(ct);
            try
            {
                _logger.LogInformation("Scanning {IP}", ip);
                var host = await ScanHostAsync(ip, options, ct);
                lock (report.Hosts) report.Hosts.Add(host);
            }
            finally
            {
                var d = Interlocked.Increment(ref done);
                progress?.Report((d, total, ip.ToString()));
                sem.Release();
            }
        });

        await Task.WhenAll(tasks);
        _logger.LogInformation("Scan terminated.");
        report = report with { EndedAt = DateTimeOffset.Now };

        // Tri stable par IP
        report.Hosts.Sort((a, b) => CompareIp(a.Ip, b.Ip));
        return report;
    }

    private async Task<HostReport> ScanHostAsync(IPAddress ip, ScanOptions options, CancellationToken ct)
    {
        var host = new HostReport { Ip = ip.ToString() };

        // 1) Ping
        var pingDiag = await DoPingAsync(ip, options.PingTimeoutMs, ct);
        host = host with { Ping = pingDiag };

        if (!pingDiag.Success)
        {
            // OPTION: tenter quand même HTTP/HTTPS
        }

        // 2) HTTP GET port 80
        var httpDiag = await DoHttpAsync(ip, options, false, ct);
        var httpsDiag = await DoHttpAsync(ip, options, true, ct);

        // Priorité HTTPS si disponible
        var finalHttp = httpsDiag.Attempted && httpsDiag.StatusCode != null
            ? httpsDiag
            : httpDiag;

        host = host with { Http = finalHttp };

        // 3) Détection AirOS (header + redirect + body)
        var (isAir, evidence) = DetectAirOS(finalHttp);
        host.IsAirOS = isAir;
        host.Evidence.AddRange(evidence);
        if (isAir && finalHttp.IsHttps)
        {
            host.Evidence.Add("Interface exposée en HTTPS uniquement");
        }

        return host;
    }

    private static async Task<PingDiagnostics> DoPingAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
    {
        try
        {
            using var ping = new Ping();
            // Utilise SendPingAsync (asynchrone) 【2-6757a8】
            var reply = await ping.SendPingAsync(ip, timeoutMs);
            return new PingDiagnostics
            {
                Attempted = true,
                Success = reply.Status == IPStatus.Success,
                Status = reply.Status.ToString(),
                RoundtripMs = reply.RoundtripTime,
                ReplyAddress = reply.Address?.ToString()
            };
        }
        catch (Exception ex)
        {
            return new PingDiagnostics
            {
                Attempted = true,
                Success = false,
                Status = "Exception",
                ExceptionType = ex.GetType().FullName,
                ExceptionMessage = ex.Message
            };
        }
    }

    private static async Task<HttpDiagnostics> DoHttpAsync(
        IPAddress ip, ScanOptions options, bool useHttps, CancellationToken ct)
    {
        var scheme = useHttps ? "https" : "http";
        var url = $"{scheme}://{ip}/";
        var sw = Stopwatch.StartNew();

        try
        {
            using var handler = new HttpClientHandler
            {
                AllowAutoRedirect = false, // important pour voir Location: /cookiechecker?uri=/ 【1-b84de5】
                ServerCertificateCustomValidationCallback =
                    HttpClientHandler.DangerousAcceptAnyServerCertificateValidator

            };

            using var http = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromMilliseconds(options.HttpTimeoutMs)
            };

            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.UserAgent.Add(new ProductInfoHeaderValue("AirOSDiscovery", "1.0"));

            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);

            var headers = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in resp.Headers)
                headers[h.Key] = h.Value.ToArray();
            foreach (var h in resp.Content.Headers)
                headers[h.Key] = h.Value.ToArray();

            string? location = resp.Headers.Location?.ToString();

            string? snippet = null;
            try
            {
                // Lire un petit extrait pour preuve (évite de stocker 2 Mo de HTML)
                var body = await resp.Content.ReadAsStringAsync(ct);
                snippet = body.Length <= options.BodySnippetMaxChars
                    ? body
                    : body[..options.BodySnippetMaxChars];
            }
            catch
            {
                // On conserve headers + status même si body illisible
            }

            sw.Stop();

            return new HttpDiagnostics
            {
                Attempted = true,
                Url = url,
                StatusCode = (int)resp.StatusCode,
                Headers = headers,
                RedirectLocation = location,
                BodySnippet = snippet,
                ElapsedMs = sw.ElapsedMilliseconds
            };
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new HttpDiagnostics
            {
                Attempted = true,
                Url = url,
                ElapsedMs = sw.ElapsedMilliseconds,
                ExceptionType = ex.GetType().FullName,
                ExceptionMessage = ex.Message
            };
        }
    }

    private static (bool isAirOS, List<string> evidence) DetectAirOS(HttpDiagnostics http)
    {
        var evidence = new List<string>();
        bool isAir = false;

        // Signatures “WhatWeb AirOS” 【1-b84de5】
        if (http.Headers.TryGetValue("Set-Cookie", out var cookies))
        {
            if (cookies.Any(c => AirosSessionCookie.IsMatch(c)))
            {
                isAir = true;
                evidence.Add("Set-Cookie contient AIROS_SESSIONID");
            }
        }

        if (!string.IsNullOrWhiteSpace(http.RedirectLocation) &&
            http.RedirectLocation.Contains("/cookiechecker?uri=/", StringComparison.OrdinalIgnoreCase))
        {
            isAir = true;
            evidence.Add("Location redirige vers /cookiechecker?uri=/");
        }

        if (!string.IsNullOrEmpty(http.BodySnippet))
        {
            if (http.BodySnippet.Contains("AirOS", StringComparison.OrdinalIgnoreCase))
            {
                isAir = true;
                evidence.Add("Body contient 'AirOS'");
            }

            // Pattern typique listé dans le plugin WhatWeb 【1-b84de5】
            if (http.BodySnippet.Contains("cache_images", StringComparison.OrdinalIgnoreCase) &&
                http.BodySnippet.Contains("main_top.png", StringComparison.OrdinalIgnoreCase))
            {
                isAir = true;
                evidence.Add("Body contient la séquence cache_images([...main_top.png...])");
            }
        }

        return (isAir, evidence);
    }

    // -------- CIDR helpers --------

    private static (IPAddress network, int prefix) ParseCidr(string cidr)
    {
        var parts = cidr.Split('/', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length != 2) throw new ArgumentException("CIDR invalide (ex: 192.168.2.0/24)");

        var ip = IPAddress.Parse(parts[0]);
        var prefix = int.Parse(parts[1]);

        if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            throw new NotSupportedException("IPv4 seulement dans cet exemple.");

        if (prefix < 0 || prefix > 32) throw new ArgumentOutOfRangeException(nameof(prefix));

        var ipBytes = ip.GetAddressBytes();
        uint ipU = ((uint)ipBytes[0] << 24) | ((uint)ipBytes[1] << 16) | ((uint)ipBytes[2] << 8) | ipBytes[3];
        uint mask = prefix == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix);
        uint netU = ipU & mask;

        var netBytes = new byte[]
        {
            (byte)(netU >> 24),
            (byte)(netU >> 16),
            (byte)(netU >> 8),
            (byte)(netU)
        };
        return (new IPAddress(netBytes), prefix);
    }

    private static IEnumerable<IPAddress> EnumerateHosts(IPAddress network, int prefix)
    {
        var n = network.GetAddressBytes();
        uint netU = ((uint)n[0] << 24) | ((uint)n[1] << 16) | ((uint)n[2] << 8) | n[3];

        uint hostBits = (uint)(32 - prefix);
        uint count = hostBits == 32 ? 0u : (1u << (int)hostBits);

        if (count <= 2)
            yield break;

        // Skip network (.0) et broadcast (.255) pour /24 typiquement
        for (uint i = 1; i < count - 1; i++)
        {
            uint ipU = netU + i;
            yield return new IPAddress(new byte[]
            {
                (byte)(ipU >> 24),
                (byte)(ipU >> 16),
                (byte)(ipU >> 8),
                (byte)(ipU)
            });
        }
    }

    private static int CompareIp(string a, string b)
    {
        static uint ToU(string s)
        {
            var p = IPAddress.Parse(s).GetAddressBytes();
            return ((uint)p[0] << 24) | ((uint)p[1] << 16) | ((uint)p[2] << 8) | p[3];
        }
        return ToU(a).CompareTo(ToU(b));
    }
}