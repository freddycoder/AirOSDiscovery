using System.Net;
using System.Net.Sockets;

namespace AirOSDiscovery.Services;

/// <summary>
/// Analyse et énumération d'une plage IPv4 notée en CIDR. Séparé du scanner pour que la page
/// puisse valider la saisie et annoncer le nombre d'hôtes avant de lancer quoi que ce soit.
/// </summary>
public static class CidrRange
{
    /// <summary>Au-delà de ce nombre d'hôtes, l'interface demande une confirmation explicite.</summary>
    public const int LargeScanThreshold = 4096;

    /// <summary>Plafond dur : refuse les plages qu'un balayage séquentiel ne terminera jamais.</summary>
    public const int MaxHosts = 65536;

    public static bool TryParse(string? cidr, out IPAddress network, out int prefix, out string? error)
    {
        network = IPAddress.None;
        prefix = 0;
        error = null;

        if (string.IsNullOrWhiteSpace(cidr))
        {
            error = "Indiquez une plage, par exemple 192.168.1.0/24.";
            return false;
        }

        var parts = cidr.Split('/', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length != 2)
        {
            error = "Format attendu : adresse/préfixe, par exemple 192.168.1.0/24.";
            return false;
        }

        if (!IPAddress.TryParse(parts[0], out var ip))
        {
            error = $"« {parts[0]} » n'est pas une adresse IP valide.";
            return false;
        }

        if (ip.AddressFamily != AddressFamily.InterNetwork)
        {
            error = "Seul l'IPv4 est pris en charge.";
            return false;
        }

        if (!int.TryParse(parts[1], out prefix))
        {
            error = $"« {parts[1]} » n'est pas un préfixe valide (0 à 32).";
            return false;
        }

        if (prefix is < 0 or > 32)
        {
            error = "Le préfixe doit être compris entre 0 et 32.";
            return false;
        }

        var mask = prefix == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix);
        network = FromUInt(ToUInt(ip) & mask);

        var count = HostCount(prefix);
        if (count == 0)
        {
            error = "Cette plage ne contient aucune adresse à balayer.";
            return false;
        }

        if (count > MaxHosts)
        {
            error = $"Plage trop vaste : {count:N0} adresses. Découpez le balayage en sous-réseaux plus petits (/16 maximum).";
            return false;
        }

        return true;
    }

    /// <summary>Nombre d'hôtes réellement balayés pour un préfixe donné.</summary>
    public static long HostCount(int prefix)
    {
        if (prefix is < 0 or > 32) return 0;

        // /32 désigne un hôte unique et /31 une liaison point à point (RFC 3021) : dans les deux
        // cas il n'y a ni adresse de réseau ni adresse de diffusion à écarter.
        if (prefix == 32) return 1;
        if (prefix == 31) return 2;

        long total = 1L << (32 - prefix);
        return total - 2;
    }

    /// <summary>Nombre d'hôtes d'une notation CIDR, ou 0 si elle est invalide.</summary>
    public static long HostCount(string? cidr)
        => TryParse(cidr, out _, out var prefix, out _) ? HostCount(prefix) : 0;

    public static IEnumerable<IPAddress> EnumerateHosts(IPAddress network, int prefix)
    {
        var netU = ToUInt(network);

        if (prefix == 32)
        {
            yield return FromUInt(netU);
            yield break;
        }

        if (prefix == 31)
        {
            yield return FromUInt(netU);
            yield return FromUInt(netU + 1);
            yield break;
        }

        ulong total = 1UL << (32 - prefix);
        for (ulong i = 1; i < total - 1; i++)
            yield return FromUInt((uint)(netU + i));
    }

    /// <summary>Notation CIDR du sous-réseau contenant <paramref name="ip"/>.</summary>
    public static string ToCidr(IPAddress ip, int prefix)
    {
        var mask = prefix == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix);
        return $"{FromUInt(ToUInt(ip) & mask)}/{prefix}";
    }

    public static int CompareIp(string a, string b) => ToUInt(IPAddress.Parse(a)).CompareTo(ToUInt(IPAddress.Parse(b)));

    public static uint ToUInt(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    public static IPAddress FromUInt(uint value) => new(new[]
    {
        (byte)(value >> 24),
        (byte)(value >> 16),
        (byte)(value >> 8),
        (byte)value
    });
}
