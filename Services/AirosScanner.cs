using AirOSDiscovery.Models;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;

namespace AirOSDiscovery.Services;

public class AirosScanner : IAirosScanner
{
    // Un unique gestionnaire partagé pour tout le processus : un gestionnaire par sonde créerait
    // son propre pool de connexions et épuiserait les ports éphémères sur une plage un peu large.
    private static readonly SocketsHttpHandler SharedHandler = CreateHandler();

    // Le délai est piloté par un jeton d'annulation à chaque requête, pas par HttpClient.Timeout,
    // pour qu'un même client serve des scans configurés différemment.
    private static readonly HttpClient SharedClient =
        new(SharedHandler, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };

    private readonly ILogger<AirosScanner> _logger;
    private readonly IUbiquitiDiscovery _discovery;

    public AirosScanner(ILogger<AirosScanner> logger, IUbiquitiDiscovery discovery)
    {
        _logger = logger;
        _discovery = discovery;
    }

    private static SocketsHttpHandler CreateHandler()
    {
        var handler = new SocketsHttpHandler
        {
            // Ne pas suivre les redirections est structurant : la redirection vers /cookiechecker
            // est elle-même une signature de détection et disparaîtrait si on la suivait.
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            PooledConnectionLifetime = TimeSpan.FromMinutes(1),
            MaxConnectionsPerServer = 4,
            AutomaticDecompression = DecompressionMethods.All,
            SslOptions = new SslClientAuthenticationOptions
            {
                // Les équipements de ce type embarquent un certificat auto-signé : le refuser
                // reviendrait à ne jamais pouvoir les interroger en HTTPS.
                RemoteCertificateValidationCallback = static (_, _, _, _) => true,
#pragma warning disable SYSLIB0039 // TLS 1.0/1.1 obsolètes, mais seuls disponibles sur AirOS 5.x.
                EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12 | SslProtocols.Tls11 | SslProtocols.Tls
#pragma warning restore SYSLIB0039
            }
        };
        return handler;
    }

    public async Task<ScanReport> ScanAsync(
        string cidr, ScanOptions options, IProgress<ScanProgress>? progress, CancellationToken ct)
    {
        if (!CidrRange.TryParse(cidr, out var network, out var prefix, out var error))
            throw new ArgumentException(error, nameof(cidr));

        var ips = CidrRange.EnumerateHosts(network, prefix).ToList();
        var total = ips.Count;

        _logger.LogInformation("Début du balayage de {Cidr} ({Total} adresses).", cidr, total);

        var report = new ScanReport(
            // Identifiant utilisable tel quel comme nom de fichier dans l'historique.
            ScanId: DateTimeOffset.Now.ToString("yyyyMMdd-HHmmss-fff"),
            Cidr: cidr,
            StartedAt: DateTimeOffset.Now,
            EndedAt: null,
            Options: options,
            Hosts: new List<HostReport>(capacity: total)
        )
        {
            PlannedHostCount = total
        };

        // 1) Découverte Ubiquiti : un seul datagramme diffusé renseigne modèle et firmware de tout
        //    le segment, y compris des équipements qui ignorent l'ICMP. Elle précède le balayage
        //    pour que chaque hôte parte avec ce que la diffusion a déjà révélé.
        var discovered = await RunDiscoveryAsync(options, ct);

        var gate = new SemaphoreSlim(options.MaxConcurrency);
        var done = 0;

        var tasks = ips.Select(async ip =>
        {
            try
            {
                await gate.WaitAsync(ct);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            try
            {
                if (ct.IsCancellationRequested) return;

                _logger.LogDebug("Balayage de {Ip}", ip);
                discovered.TryGetValue(ip.ToString(), out var device);

                var host = await ScanHostAsync(ip, options, device, ct);
                lock (report.Hosts) report.Hosts.Add(host);

                var completed = Interlocked.Increment(ref done);
                progress?.Report(new ScanProgress(completed, total, ip.ToString(), host));
            }
            catch (OperationCanceledException)
            {
                // Annulation demandée : l'hôte est simplement absent du rapport partiel.
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Échec inattendu du balayage de {Ip}", ip);
            }
            finally
            {
                gate.Release();
            }
        });

        await Task.WhenAll(tasks);

        // 2) Un équipement découvert hors de la plage balayée est signalé plutôt qu'ignoré : c'est
        //    souvent une antenne restée sur son adresse d'usine ou sur un ancien plan d'adressage.
        AppendOutOfRangeDevices(report, discovered, network, prefix);

        report.Hosts.Sort((a, b) => CidrRange.CompareIp(a.Ip, b.Ip));

        var cancelled = ct.IsCancellationRequested;
        report = report with { EndedAt = DateTimeOffset.Now };
        report.Cancelled = cancelled;

        _logger.LogInformation(
            "Balayage {State} : {Scanned}/{Total} adresses, {Detected} équipement(s) reconnu(s).",
            cancelled ? "interrompu" : "terminé", report.Hosts.Count, total, report.DetectedCount);

        return report;
    }

    private async Task<Dictionary<string, DiscoveredDevice>> RunDiscoveryAsync(ScanOptions options, CancellationToken ct)
    {
        var byIp = new Dictionary<string, DiscoveredDevice>();
        if (!options.UseUbiquitiDiscovery) return byIp;

        foreach (var device in await _discovery.DiscoverAsync(options.DiscoveryTimeoutMs, ct))
        {
            byIp[device.Ip] = device;

            // Un équipement multi-adresses (pont, VLAN de gestion) doit être reconnu quelle que
            // soit celle par laquelle le balayage le rencontre.
            foreach (var address in device.Addresses) byIp.TryAdd(address, device);
        }

        return byIp;
    }

    private static void AppendOutOfRangeDevices(
        ScanReport report, Dictionary<string, DiscoveredDevice> discovered, IPAddress network, int prefix)
    {
        var mask = prefix == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix);
        var networkValue = CidrRange.ToUInt(network);

        foreach (var device in discovered.Values.DistinctBy(d => d.Ip))
        {
            if (!IPAddress.TryParse(device.Ip, out var ip)) continue;
            if ((CidrRange.ToUInt(ip) & mask) == networkValue) continue;
            if (report.Hosts.Any(h => h.Ip == device.Ip)) continue;

            var host = new HostReport
            {
                Ip = device.Ip,
                Mac = device.Mac,
                Vendor = OuiRegistry.Lookup(device.Mac),
                Hostname = device.Hostname,
                Model = device.Model,
                Firmware = device.Firmware
            };

            var detection = DeviceSignatures.Detect(new SignatureContext(host.Http, host.Mac, host.Vendor, device));
            host.Product = detection.Product;
            host.IsAirOS = detection.IsAirOS;
            host.Evidence.AddRange(detection.Evidence);
            host.Evidence.Add("Découvert hors de la plage balayée");

            report.Hosts.Add(host);
        }
    }

    private async Task<HostReport> ScanHostAsync(
        IPAddress ip, ScanOptions options, DiscoveredDevice? device, CancellationToken ct)
    {
        var host = new HostReport { Ip = ip.ToString() };

        // 1) Ping. Un échec n'arrête rien : beaucoup d'équipements filtrent l'ICMP tout en
        //    exposant leur interface web.
        host = host with { Ping = await DoPingAsync(ip, options.PingTimeoutMs, ct) };

        // 2) Sonde TCP. Plus fiable que l'ICMP pour l'atteignabilité, et surtout : une connexion
        //    refusée ou expirée sur 80 et 443 rend la sonde HTTP inutile, ce qui évite deux
        //    délais d'attente complets sur chacune des adresses vides de la plage.
        var tcp = await DoTcpAsync(ip, options, ct);
        host = host with { Tcp = tcp };

        var webPortOpen = tcp.OpenPorts.Contains(80) || tcp.OpenPorts.Contains(443);
        if (webPortOpen || device is not null)
        {
            var httpDiag = tcp.OpenPorts.Contains(80) || !tcp.Attempted || device is not null
                ? await DoHttpAsync(ip, options, useHttps: false, ct)
                : new HttpDiagnostics();

            var httpsDiag = tcp.OpenPorts.Contains(443) || !tcp.Attempted || device is not null
                ? await DoHttpAsync(ip, options, useHttps: true, ct)
                : new HttpDiagnostics();

            // Le diagnostic HTTPS prime dès qu'il a produit un code de statut.
            host = host with
            {
                Http = httpsDiag.Attempted && httpsDiag.StatusCode is not null ? httpsDiag : httpDiag
            };
        }

        // 3) Adresse MAC, uniquement pour les hôtes ayant donné signe de vie : sur une adresse
        //    inoccupée, la requête ARP attendrait son propre délai d'expiration pour rien.
        if (options.ResolveMac && (host.Ping.Success || tcp.AnyOpen || host.Http.StatusCode is not null || device is not null))
            host.Mac = await MacLookup.ResolveAsync(ip, ct);

        host.Mac ??= device?.Mac;
        host.Vendor = OuiRegistry.Lookup(host.Mac);

        host.Hostname = device?.Hostname;
        host.Model = device?.Model;
        host.Firmware = device?.Firmware;

        // 4) Verdict du registre de signatures.
        var detection = DeviceSignatures.Detect(new SignatureContext(host.Http, host.Mac, host.Vendor, device));
        host.Product = detection.Product;
        host.IsAirOS = detection.IsAirOS;
        host.Evidence.AddRange(detection.Evidence);

        if (host.IsDetected && tcp.OpenPorts.Contains(443) && !tcp.OpenPorts.Contains(80))
            host.Evidence.Add("Interface exposée en HTTPS uniquement");

        return host;
    }

    private static async Task<PingDiagnostics> DoPingAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
    {
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(ip, TimeSpan.FromMilliseconds(timeoutMs), cancellationToken: ct);
            return new PingDiagnostics
            {
                Attempted = true,
                Success = reply.Status == IPStatus.Success,
                Status = reply.Status.ToString(),
                RoundtripMs = reply.RoundtripTime,
                ReplyAddress = reply.Address?.ToString()
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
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

    private static async Task<TcpDiagnostics> DoTcpAsync(IPAddress ip, ScanOptions options, CancellationToken ct)
    {
        if (options.TcpPorts.Count == 0) return new TcpDiagnostics();

        var probes = options.TcpPorts.Select(async port =>
        {
            using var client = new TcpClient(AddressFamily.InterNetwork);
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(ct);
            attempt.CancelAfter(options.TcpTimeoutMs);

            try
            {
                await client.ConnectAsync(ip, port, attempt.Token);
                return port;
            }
            catch (Exception)
            {
                // Port fermé, filtré, ou délai dépassé : dans les trois cas il n'y a rien à y lire.
                return (int?)null;
            }
        });

        var results = await Task.WhenAll(probes);
        ct.ThrowIfCancellationRequested();

        return new TcpDiagnostics
        {
            Attempted = true,
            OpenPorts = results.Where(p => p.HasValue).Select(p => p!.Value).Order().ToList()
        };
    }

    private static async Task<HttpDiagnostics> DoHttpAsync(
        IPAddress ip, ScanOptions options, bool useHttps, CancellationToken ct)
    {
        var url = $"{(useHttps ? "https" : "http")}://{ip}/";
        var stopwatch = Stopwatch.StartNew();

        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(ct);
        attempt.CancelAfter(options.HttpTimeoutMs);

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.UserAgent.Add(new ProductInfoHeaderValue("AirOSDiscovery", AppInfo.Version));

            using var response = await SharedClient.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, attempt.Token);

            var headers = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
            foreach (var header in response.Headers) headers[header.Key] = header.Value.ToArray();
            foreach (var header in response.Content.Headers) headers[header.Key] = header.Value.ToArray();

            string? snippet = null;
            try
            {
                // Un extrait suffit comme preuve et évite de conserver des mégaoctets de HTML.
                var body = await response.Content.ReadAsStringAsync(attempt.Token);
                snippet = body.Length <= options.BodySnippetMaxChars ? body : body[..options.BodySnippetMaxChars];
            }
            catch (Exception)
            {
                // Corps illisible : les en-têtes et le statut gardent toute leur valeur.
            }

            stopwatch.Stop();

            return new HttpDiagnostics
            {
                Attempted = true,
                Url = url,
                StatusCode = (int)response.StatusCode,
                Headers = headers,
                RedirectLocation = response.Headers.Location?.ToString(),
                BodySnippet = snippet,
                ElapsedMs = stopwatch.ElapsedMilliseconds
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            stopwatch.Stop();

            var timedOut = ex is OperationCanceledException;
            return new HttpDiagnostics
            {
                Attempted = true,
                Url = url,
                ElapsedMs = stopwatch.ElapsedMilliseconds,
                ExceptionType = timedOut ? "System.TimeoutException" : ex.GetType().FullName,
                ExceptionMessage = timedOut ? $"Délai de {options.HttpTimeoutMs} ms dépassé." : ex.Message
            };
        }
    }
}
