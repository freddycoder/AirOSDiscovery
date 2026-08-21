using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace AirOSDiscovery.Services;

/// <summary>
/// Résolution de l'adresse MAC d'un hôte du segment local. La MAC constitue un signal de détection
/// indépendant du HTTP — elle identifie le fabricant même quand l'interface web est inaccessible —
/// et sert de clé stable pour l'historique et les annotations.
/// </summary>
public static partial class MacLookup
{
    // DllImport plutôt que LibraryImport : ce dernier impose d'activer le code non sécurisé sur
    // l'ensemble du projet pour un unique appel système.
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref uint physicalAddrLen);

    private const int NoError = 0;

    private static readonly Lazy<List<(uint Network, uint Mask)>> LocalSegments = new(LoadLocalSegments);

    /// <summary>
    /// Vrai si l'adresse appartient à l'un des sous-réseaux directement connectés. En dehors, la
    /// requête ARP ne peut aboutir et bloquerait inutilement jusqu'à expiration du délai système.
    /// </summary>
    public static bool IsOnLocalSegment(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
        var value = CidrRange.ToUInt(ip);
        return LocalSegments.Value.Any(s => (value & s.Mask) == s.Network);
    }

    /// <summary>Adresse MAC normalisée (AA:BB:CC:DD:EE:FF), ou null si elle ne peut être résolue.</summary>
    public static async Task<string?> ResolveAsync(IPAddress ip, CancellationToken ct)
    {
        if (!IsOnLocalSegment(ip)) return null;

        try
        {
            if (OperatingSystem.IsWindows())
                return await Task.Run(() => ResolveViaSendArp(ip), ct);

            return await ResolveViaArpTableAsync(ip, ct);
        }
        catch (Exception)
        {
            // Une MAC absente n'est jamais bloquante : le reste du diagnostic garde sa valeur.
            return null;
        }
    }

    private static string? ResolveViaSendArp(IPAddress ip)
    {
        var buffer = new byte[6];
        uint length = (uint)buffer.Length;
        var dest = BitConverter.ToUInt32(ip.GetAddressBytes(), 0);

        if (SendARP(dest, 0, buffer, ref length) != NoError || length < 6) return null;
        if (buffer.All(b => b == 0)) return null;

        return Format(buffer);
    }

    // ---- Repli hors Windows : lecture de la table ARP du système ----

    private static readonly SemaphoreSlim TableGate = new(1, 1);
    private static Dictionary<string, string> _arpTable = new();
    private static DateTime _arpTableLoadedUtc = DateTime.MinValue;

    private static async Task<string?> ResolveViaArpTableAsync(IPAddress ip, CancellationToken ct)
    {
        await TableGate.WaitAsync(ct);
        try
        {
            if (DateTime.UtcNow - _arpTableLoadedUtc > TimeSpan.FromSeconds(5))
            {
                _arpTable = await ReadArpTableAsync(ct);
                _arpTableLoadedUtc = DateTime.UtcNow;
            }
        }
        finally
        {
            TableGate.Release();
        }

        return _arpTable.TryGetValue(ip.ToString(), out var mac) ? mac : null;
    }

    private static async Task<Dictionary<string, string>> ReadArpTableAsync(CancellationToken ct)
    {
        var table = new Dictionary<string, string>();
        try
        {
            using var proc = Process.Start(new ProcessStartInfo("arp", "-an")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            });
            if (proc is null) return table;

            var output = await proc.StandardOutput.ReadToEndAsync(ct);
            await proc.WaitForExitAsync(ct);

            foreach (Match m in ArpLine().Matches(output))
            {
                var mac = Normalize(m.Groups["mac"].Value);
                if (mac is not null) table[m.Groups["ip"].Value] = mac;
            }
        }
        catch (Exception)
        {
            // Pas de commande arp disponible : on renonce silencieusement à la MAC.
        }
        return table;
    }

    [GeneratedRegex(@"(?<ip>\d{1,3}(?:\.\d{1,3}){3}).*?(?<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})")]
    private static partial Regex ArpLine();

    // ---- Utilitaires ----

    private static List<(uint Network, uint Mask)> LoadLocalSegments()
    {
        var segments = new List<(uint, uint)>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

            foreach (var addr in nic.GetIPProperties().UnicastAddresses)
            {
                if (addr.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                var prefix = addr.PrefixLength;
                if (prefix is <= 0 or > 32) continue;

                var mask = prefix == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix);
                segments.Add((CidrRange.ToUInt(addr.Address) & mask, mask));
            }
        }
        return segments;
    }

    public static string Format(ReadOnlySpan<byte> mac)
    {
        Span<char> buffer = stackalloc char[17];
        for (var i = 0; i < 6; i++)
        {
            if (i > 0) buffer[i * 3 - 1] = ':';
            mac[i].TryFormat(buffer.Slice(i * 3, 2), out _, "X2");
        }
        return new string(buffer);
    }

    /// <summary>Ramène une MAC écrite avec ':' ou '-' à la forme canonique en majuscules.</summary>
    public static string? Normalize(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac)) return null;
        var hex = mac.Replace(":", "").Replace("-", "").Replace(".", "").Trim();
        if (hex.Length != 12 || !hex.All(Uri.IsHexDigit)) return null;
        return string.Join(':', Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2).ToUpperInvariant()));
    }
}
