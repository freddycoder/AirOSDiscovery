using System.Net;
using System.Text.Json.Serialization;

namespace AirOSDiscovery.Models;

public record ScanOptions(
    int PingTimeoutMs = 750,
    int HttpTimeoutMs = 1500,
    int MaxConcurrency = 64,
    int BodySnippetMaxChars = 4096
);

public record ScanReport(
    string ScanId,
    string Cidr,
    DateTimeOffset StartedAt,
    DateTimeOffset? EndedAt,
    ScanOptions Options,
    List<HostReport> Hosts
);

public record HostReport
{
    public string Ip { get; init; } = "";
    public PingDiagnostics Ping { get; init; } = new();
    public HttpDiagnostics Http { get; init; } = new();
    public bool IsAirOS { get; set; }
    public List<string> Evidence { get; init; } = new();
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