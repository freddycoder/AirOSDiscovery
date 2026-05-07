using AirOSDiscovery.Models;

namespace AirOSDiscovery.Services;

public interface IAirosScanner
{
    Task<ScanReport> ScanAsync(string cidr, ScanOptions options, IProgress<(int done, int total, string? ip)>? progress, CancellationToken ct);
}