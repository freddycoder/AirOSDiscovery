using AirOSDiscovery.Models;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace AirOSDiscovery.Services;

/// <summary>
/// Sous-réseaux des interfaces actives de la machine. Sert à proposer une plage par défaut plutôt
/// que d'obliger le technicien à calculer son CIDR à la main.
/// </summary>
public static class LocalNetworks
{
    public static List<LocalSubnet> Enumerate()
    {
        var result = new List<LocalSubnet>();

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

            foreach (var addr in nic.GetIPProperties().UnicastAddresses)
            {
                if (addr.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                if (IPAddress.IsLoopback(addr.Address)) continue;

                // 169.254.x.x : l'interface n'a pas obtenu de bail DHCP, rien à balayer.
                var bytes = addr.Address.GetAddressBytes();
                if (bytes[0] == 169 && bytes[1] == 254) continue;

                var prefix = addr.PrefixLength;
                if (prefix is <= 0 or > 32) continue;

                var count = CidrRange.HostCount(prefix);
                if (count is 0 or > CidrRange.MaxHosts) continue;

                var cidr = CidrRange.ToCidr(addr.Address, prefix);
                if (result.Any(s => s.Cidr == cidr)) continue;

                result.Add(new LocalSubnet(cidr, nic.Name, addr.Address.ToString(), (int)count));
            }
        }

        // Les petits sous-réseaux d'abord : ce sont les plus probables et les plus rapides à balayer.
        return result.OrderBy(s => s.HostCount).ThenBy(s => s.InterfaceName).ToList();
    }

    /// <summary>Plage proposée au premier chargement, ou null si la machine n'a aucune interface exploitable.</summary>
    public static string? DefaultCidr() => Enumerate().FirstOrDefault()?.Cidr;
}
