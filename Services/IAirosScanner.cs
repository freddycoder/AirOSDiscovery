using AirOSDiscovery.Models;

namespace AirOSDiscovery.Services;

public interface IAirosScanner
{
    /// <summary>
    /// Balaie la plage indiquée. L'avancement remonte chaque hôte terminé afin que l'interface
    /// puisse l'afficher sans attendre la fin. Une annulation ne lève pas d'exception : le rapport
    /// retourné est alors partiel et son indicateur <see cref="ScanReport.Cancelled"/> est vrai.
    /// </summary>
    /// <exception cref="ArgumentException">La notation CIDR est invalide.</exception>
    Task<ScanReport> ScanAsync(string cidr, ScanOptions options, IProgress<ScanProgress>? progress, CancellationToken ct);
}
