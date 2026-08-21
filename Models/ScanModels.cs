namespace AirOSDiscovery.Models;

public record ScanOptions(
    int PingTimeoutMs = 750,
    int HttpTimeoutMs = 1500,
    int MaxConcurrency = 64,
    int BodySnippetMaxChars = 4096,
    int TcpTimeoutMs = 700,
    bool ResolveMac = true,
    bool UseUbiquitiDiscovery = true,
    int DiscoveryTimeoutMs = 2000
)
{
    /// <summary>Ports interrogés par la sonde TCP (plus fiable que l'ICMP pour l'atteignabilité).</summary>
    public IReadOnlyList<int> TcpPorts { get; init; } = [80, 443, 22];
}

public record ScanReport(
    string ScanId,
    string Cidr,
    DateTimeOffset StartedAt,
    DateTimeOffset? EndedAt,
    ScanOptions Options,
    List<HostReport> Hosts
)
{
    /// <summary>Vrai lorsque le technicien a interrompu le balayage : le rapport est alors partiel.</summary>
    public bool Cancelled { get; set; }

    /// <summary>Nombre d'adresses de la plage, y compris celles non encore balayées si le scan a été annulé.</summary>
    public int PlannedHostCount { get; init; }

    /// <summary>Version de l'outil ayant produit le rapport, pour l'exploitation d'un export ancien.</summary>
    public string AppVersion { get; init; } = AppInfo.Version;

    public int DetectedCount => Hosts.Count(h => h.IsDetected);
}

public record HostReport
{
    public string Ip { get; init; } = "";
    public PingDiagnostics Ping { get; init; } = new();
    public TcpDiagnostics Tcp { get; init; } = new();
    public HttpDiagnostics Http { get; init; } = new();

    /// <summary>Adresse MAC résolue via la table ARP, absente si l'hôte est hors du domaine de diffusion.</summary>
    public string? Mac { get; set; }

    /// <summary>Fabricant déduit du préfixe OUI de la MAC.</summary>
    public string? Vendor { get; set; }

    public string? Hostname { get; set; }
    public string? Model { get; set; }
    public string? Firmware { get; set; }

    /// <summary>Produit reconnu par le registre de signatures (AirOS, RouterOS, ...), null si aucun.</summary>
    public string? Product { get; set; }

    public bool IsAirOS { get; set; }

    /// <summary>Vrai dès qu'un produit a été reconnu, AirOS ou non.</summary>
    public bool IsDetected => Product is not null;

    public List<string> Evidence { get; init; } = new();

    /// <summary>Étiquette libre saisie par le technicien, conservée d'un scan à l'autre via la MAC.</summary>
    public string? Note { get; set; }

    /// <summary>Vrai si l'hôte a donné un signe de vie, quel qu'en soit le moyen.</summary>
    public bool Responded =>
        Ping.Success || Tcp.AnyOpen || Http.StatusCode is not null || Mac is not null;

    /// <summary>URL de l'interface d'administration, en préférant le schéma qui a répondu.</summary>
    public string AdminUrl =>
        Http.IsHttps || (Tcp.OpenPorts.Contains(443) && !Tcp.OpenPorts.Contains(80))
            ? $"https://{Ip}/"
            : $"http://{Ip}/";
}

public record PingDiagnostics
{
    public bool Attempted { get; init; }
    public bool Success { get; init; }
    public string? Status { get; init; }
    public long? RoundtripMs { get; init; }
    public string? ReplyAddress { get; init; }
    public string? ExceptionType { get; init; }
    public string? ExceptionMessage { get; init; }
}

public record TcpDiagnostics
{
    public bool Attempted { get; init; }
    public List<int> OpenPorts { get; init; } = new();
    public bool AnyOpen => OpenPorts.Count > 0;
}

public record HttpDiagnostics
{
    public bool Attempted { get; init; }
    public string? Url { get; init; }
    public int? StatusCode { get; init; }
    public Dictionary<string, string[]> Headers { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public string? RedirectLocation { get; init; }
    public string? BodySnippet { get; init; }
    public long? ElapsedMs { get; init; }
    public string? ExceptionType { get; init; }
    public string? ExceptionMessage { get; init; }
    public bool IsHttps => Url?.StartsWith("https") ?? false;
}

/// <summary>Avancement remonté à la page ; <see cref="Host"/> permet l'affichage au fil de l'eau.</summary>
public record ScanProgress(int Done, int Total, string? CurrentIp, HostReport? Host);

/// <summary>Réponse brute au protocole de découverte Ubiquiti (UDP 10001).</summary>
public record DiscoveredDevice
{
    public string Ip { get; init; } = "";
    public string? Mac { get; init; }
    public string? Hostname { get; init; }
    public string? Model { get; init; }
    public string? Firmware { get; init; }
    public string? Product { get; init; }
    public string? Essid { get; init; }

    /// <summary>Code de plateforme en tête du firmware (« XM » dans « XM.ar7240.v5.6.15… »).</summary>
    public string? Platform { get; init; }

    public List<string> Addresses { get; init; } = new();
}

/// <summary>Sous-réseau d'une interface locale, proposé comme plage à balayer.</summary>
public record LocalSubnet(string Cidr, string InterfaceName, string LocalIp, int HostCount);

public enum ChangeKind
{
    Apparu,
    Disparu,
    FirmwareModifie,
    IpModifiee
}

public record HostChange(ChangeKind Kind, string Ip, string? Mac, string? Label, string? Before, string? After);

public record ScanComparison(
    string PreviousScanId,
    DateTimeOffset PreviousStartedAt,
    List<HostChange> Changes
);

/// <summary>Entrée de l'historique, suffisante pour la liste sans recharger le rapport complet.</summary>
public record ScanSummary(
    string ScanId,
    string Cidr,
    DateTimeOffset StartedAt,
    int HostCount,
    int DetectedCount,
    bool Cancelled
);

/// <summary>
/// Valeurs proposées au chargement de la page, lisibles depuis la section « Scan » du fichier
/// appsettings.json pour qu'un technicien adapte l'outil à son réseau sans recompiler.
/// </summary>
public class ScanDefaults
{
    /// <summary>Plage par défaut ; si elle est vide, le sous-réseau de la machine est proposé.</summary>
    public string? Cidr { get; set; }

    public int PingTimeoutMs { get; set; } = 750;
    public int HttpTimeoutMs { get; set; } = 1500;
    public int TcpTimeoutMs { get; set; } = 700;
    public int MaxConcurrency { get; set; } = 64;
    public int DiscoveryTimeoutMs { get; set; } = 2000;
    public bool UseUbiquitiDiscovery { get; set; } = true;
    public bool ResolveMac { get; set; } = true;

    public ScanOptions ToOptions() => new(
        PingTimeoutMs: PingTimeoutMs,
        HttpTimeoutMs: HttpTimeoutMs,
        MaxConcurrency: MaxConcurrency,
        TcpTimeoutMs: TcpTimeoutMs,
        ResolveMac: ResolveMac,
        UseUbiquitiDiscovery: UseUbiquitiDiscovery,
        DiscoveryTimeoutMs: DiscoveryTimeoutMs);
}

public static class AppInfo
{
    public static string Version { get; } =
        typeof(AppInfo).Assembly
            .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>()
            .FirstOrDefault()?.InformationalVersion
            .Split('+')[0]
        ?? typeof(AppInfo).Assembly.GetName().Version?.ToString()
        ?? "0.0.0";
}
