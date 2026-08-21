using AirOSDiscovery.Models;
using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace AirOSDiscovery.Services;

public interface IUbiquitiDiscovery
{
    Task<List<DiscoveredDevice>> DiscoverAsync(int timeoutMs, CancellationToken ct);
}

/// <summary>
/// Protocole de découverte Ubiquiti (UDP 10001). Un datagramme diffusé sur le segment suffit :
/// chaque équipement répond avec sa MAC, son nom d'hôte, son modèle et sa version de firmware,
/// sans authentification et sans dépendre ni de l'ICMP ni de l'interface web. C'est le mécanisme
/// employé par l'outil de découverte officiel d'Ubiquiti.
/// </summary>
public partial class UbiquitiDiscovery : IUbiquitiDiscovery
{
    private const int DiscoveryPort = 10001;

    // Requête version 1 (compatible AirOS anciens) et version 2 (AirOS 6, EdgeOS, UniFi).
    private static readonly byte[] RequestV1 = [0x01, 0x00, 0x00, 0x00];
    private static readonly byte[] RequestV2 = [0x02, 0x08, 0x00, 0x00];

    private readonly ILogger<UbiquitiDiscovery> _logger;

    public UbiquitiDiscovery(ILogger<UbiquitiDiscovery> logger) => _logger = logger;

    public async Task<List<DiscoveredDevice>> DiscoverAsync(int timeoutMs, CancellationToken ct)
    {
        var found = new Dictionary<string, DiscoveredDevice>();

        try
        {
            using var udp = new UdpClient(new IPEndPoint(IPAddress.Any, 0)) { EnableBroadcast = true };
            var targets = BroadcastTargets();

            using var window = CancellationTokenSource.CreateLinkedTokenSource(ct);
            window.CancelAfter(timeoutMs);

            var listener = ReceiveLoopAsync(udp, found, window.Token);

            // Trois salves étalées sur la fenêtre d'écoute : l'UDP n'est pas fiable et un
            // équipement chargé peut laisser passer le premier datagramme.
            for (var salvo = 0; salvo < 3 && !window.IsCancellationRequested; salvo++)
            {
                foreach (var target in targets)
                {
                    foreach (var request in new[] { RequestV1, RequestV2 })
                    {
                        try
                        {
                            await udp.SendAsync(request, target, window.Token);
                        }
                        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
                        {
                            // Interface sans route utilisable : les autres cibles restent valides.
                        }
                    }
                }

                try
                {
                    await Task.Delay(timeoutMs / 4, window.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }

            await listener;
        }
        catch (OperationCanceledException)
        {
            // Fenêtre d'écoute close ou scan annulé : on retourne ce qui a été collecté.
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "La découverte Ubiquiti a échoué ; le balayage CIDR reste disponible.");
        }

        var devices = found.Values.OrderBy(d => d.Ip, Comparer<string>.Create(CidrRange.CompareIp)).ToList();
        _logger.LogInformation("Découverte Ubiquiti : {Count} équipement(s).", devices.Count);
        return devices;
    }

    private async Task ReceiveLoopAsync(UdpClient udp, Dictionary<string, DiscoveredDevice> found, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult result;
            try
            {
                result = await udp.ReceiveAsync(ct);
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                return;
            }

            var device = Parse(result.Buffer, result.RemoteEndPoint.Address);
            if (device is null) continue;

            lock (found) found[device.Ip] = device;
        }
    }

    /// <summary>Diffusion générale plus la diffusion dirigée de chaque interface active.</summary>
    private static List<IPEndPoint> BroadcastTargets()
    {
        var targets = new List<IPEndPoint> { new(IPAddress.Broadcast, DiscoveryPort) };

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

            foreach (var addr in nic.GetIPProperties().UnicastAddresses)
            {
                if (addr.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                var prefix = addr.PrefixLength;
                if (prefix is <= 0 or >= 31) continue;

                var mask = 0xFFFFFFFFu << (32 - prefix);
                var broadcast = CidrRange.FromUInt((CidrRange.ToUInt(addr.Address) & mask) | ~mask);
                var endpoint = new IPEndPoint(broadcast, DiscoveryPort);
                if (!targets.Any(t => t.Equals(endpoint))) targets.Add(endpoint);
            }
        }

        return targets;
    }

    // ---- Analyse de la réponse ----
    //
    // En-tête : version (1 o), commande (1 o), longueur de la charge utile (2 o, gros-boutiste).
    // Puis une suite de champs TLV : type (1 o), longueur (2 o, gros-boutiste), valeur.

    private const byte TlvMac = 0x01;
    private const byte TlvMacAndIp = 0x02;
    private const byte TlvFirmwareFull = 0x03;
    private const byte TlvHostname = 0x0B;
    private const byte TlvProduct = 0x0C;
    private const byte TlvEssid = 0x0D;
    private const byte TlvModelName = 0x14;
    private const byte TlvModelShort = 0x15;
    private const byte TlvFirmwareShort = 0x16;

    public static DiscoveredDevice? Parse(byte[] buffer, IPAddress remote)
    {
        if (buffer.Length < 4) return null;

        string? mac = null, hostname = null, product = null, essid = null;
        string? modelName = null, modelShort = null, firmwareFull = null, firmwareShort = null;
        var addresses = new List<string>();

        var offset = 4;
        while (offset + 3 <= buffer.Length)
        {
            var type = buffer[offset];
            int length = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(offset + 1, 2));
            offset += 3;

            if (length < 0 || offset + length > buffer.Length) break;
            var value = buffer.AsSpan(offset, length);
            offset += length;

            switch (type)
            {
                case TlvMac when length >= 6:
                    mac ??= MacLookup.Format(value[..6]);
                    break;

                case TlvMacAndIp when length >= 10:
                    mac ??= MacLookup.Format(value[..6]);
                    var ip = new IPAddress(value.Slice(6, 4)).ToString();
                    if (!addresses.Contains(ip)) addresses.Add(ip);
                    break;

                case TlvFirmwareFull: firmwareFull = Text(value); break;
                case TlvHostname: hostname = Text(value); break;
                case TlvProduct: product = Text(value); break;
                case TlvEssid: essid = Text(value); break;
                case TlvModelName: modelName = Text(value); break;
                case TlvModelShort: modelShort = Text(value); break;
                case TlvFirmwareShort: firmwareShort = Text(value); break;
            }
        }

        // Une réponse sans le moindre champ exploitable n'est pas un équipement Ubiquiti.
        if (mac is null && hostname is null && firmwareFull is null && modelName is null) return null;

        return new DiscoveredDevice
        {
            Ip = remote.ToString(),
            Mac = mac,
            Hostname = hostname,
            Model = modelName ?? modelShort ?? product,
            Firmware = firmwareShort ?? ShortVersion(firmwareFull) ?? firmwareFull,
            Platform = PlatformCode(firmwareFull),
            Product = product,
            Essid = essid,
            Addresses = addresses
        };
    }

    private static string? Text(ReadOnlySpan<byte> value)
    {
        if (value.Length == 0) return null;
        var text = Encoding.UTF8.GetString(value).TrimEnd('\0').Trim();
        return string.IsNullOrWhiteSpace(text) ? null : text;
    }

    /// <summary>Extrait « v5.6.15 » d'une chaîne du type « XM.ar7240.v5.6.15.29289.160303.1145 ».</summary>
    private static string? ShortVersion(string? firmware)
    {
        if (firmware is null) return null;
        var match = VersionPattern().Match(firmware);
        return match.Success ? match.Value : null;
    }

    [GeneratedRegex(@"v\d+\.\d+(\.\d+)?")]
    private static partial Regex VersionPattern();

    /// <summary>Extrait « XM » d'une chaîne du type « XM.ar7240.v5.6.15.29289.160303.1145 ».</summary>
    private static string? PlatformCode(string? firmware)
    {
        if (string.IsNullOrWhiteSpace(firmware)) return null;
        var code = firmware.Split('.', 2)[0].Trim();
        return code.Length is > 0 and <= 4 ? code : null;
    }
}
