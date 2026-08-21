using AirOSDiscovery.Models;

namespace AirOSDiscovery.Services;

/// <summary>
/// Comparaison de deux balayages de la même plage. L'adresse MAC sert de clé quand elle est connue,
/// ce qui permet de suivre un équipement même s'il a changé d'adresse IP entre deux passages.
/// </summary>
public static class ScanComparer
{
    public static ScanComparison Compare(ScanReport previous, ScanReport current)
    {
        var before = Index(previous);
        var after = Index(current);
        var changes = new List<HostChange>();

        foreach (var (key, host) in after)
        {
            if (!before.TryGetValue(key, out var old))
            {
                changes.Add(new HostChange(ChangeKind.Apparu, host.Ip, host.Mac, Label(host), null, Label(host)));
                continue;
            }

            if (old.Ip != host.Ip)
                changes.Add(new HostChange(ChangeKind.IpModifiee, host.Ip, host.Mac, Label(host), old.Ip, host.Ip));

            if (!string.IsNullOrWhiteSpace(old.Firmware) &&
                !string.IsNullOrWhiteSpace(host.Firmware) &&
                !string.Equals(old.Firmware, host.Firmware, StringComparison.OrdinalIgnoreCase))
            {
                changes.Add(new HostChange(
                    ChangeKind.FirmwareModifie, host.Ip, host.Mac, Label(host), old.Firmware, host.Firmware));
            }
        }

        foreach (var (key, host) in before)
        {
            if (!after.ContainsKey(key))
                changes.Add(new HostChange(ChangeKind.Disparu, host.Ip, host.Mac, Label(host), Label(host), null));
        }

        return new ScanComparison(
            previous.ScanId,
            previous.StartedAt,
            changes.OrderBy(c => c.Kind).ThenBy(c => c.Ip, Comparer<string>.Create(CidrRange.CompareIp)).ToList());
    }

    /// <summary>
    /// Seuls les hôtes ayant donné signe de vie sont indexés : sans ce filtre, chaque adresse
    /// inoccupée d'un /24 produirait une ligne de changement à chaque comparaison.
    /// </summary>
    private static Dictionary<string, HostReport> Index(ScanReport report)
    {
        var index = new Dictionary<string, HostReport>(StringComparer.OrdinalIgnoreCase);
        foreach (var host in report.Hosts.Where(h => h.IsDetected || h.Responded))
            index[KeyFor(host)] = host;
        return index;
    }

    /// <summary>Clé de suivi d'un hôte : sa MAC si elle est connue, son IP sinon.</summary>
    public static string KeyFor(HostReport host)
        => MacLookup.Normalize(host.Mac) ?? $"ip:{host.Ip}";

    private static string Label(HostReport host)
        => host.Note
           ?? host.Hostname
           ?? host.Model
           ?? host.Product
           ?? host.Vendor
           ?? host.Ip;
}
