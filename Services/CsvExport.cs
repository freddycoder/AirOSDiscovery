using AirOSDiscovery.Models;
using System.Globalization;
using System.Text;

namespace AirOSDiscovery.Services;

/// <summary>
/// Export tabulaire du rapport. Le JSON reste la référence pour diagnostiquer un balayage ;
/// le CSV vise l'inventaire, ouvert directement dans un tableur.
/// </summary>
public static class CsvExport
{
    // Point-virgule et marque d'ordre des octets : sans les deux, Excel en configuration française
    // place toute la ligne dans une seule colonne et abîme les accents.
    private const char Separator = ';';
    private const char ByteOrderMark = '﻿';

    private static readonly string[] Columns =
    [
        "IP", "MAC", "Fabricant", "Produit", "Modele", "Firmware", "Nom d'hote", "Annotation",
        "Ping", "Ping (ms)", "Ports ouverts", "Code HTTP", "URL", "AirOS", "Preuves"
    ];

    public static string Build(IEnumerable<HostReport> hosts)
    {
        var builder = new StringBuilder();
        builder.Append(ByteOrderMark);
        builder.AppendLine(string.Join(Separator, Columns));

        foreach (var host in hosts)
        {
            builder.AppendLine(string.Join(Separator, new[]
            {
                host.Ip,
                host.Mac ?? "",
                host.Vendor ?? "",
                host.Product ?? "",
                host.Model ?? "",
                host.Firmware ?? "",
                host.Hostname ?? "",
                host.Note ?? "",
                host.Ping.Attempted ? (host.Ping.Success ? "OK" : $"Échec ({host.Ping.Status})") : "",
                host.Ping.RoundtripMs?.ToString(CultureInfo.InvariantCulture) ?? "",
                string.Join(' ', host.Tcp.OpenPorts),
                host.Http.StatusCode?.ToString(CultureInfo.InvariantCulture) ?? "",
                host.Http.StatusCode is not null ? host.AdminUrl : "",
                host.IsAirOS ? "Oui" : "Non",
                string.Join(" | ", host.Evidence)
            }.Select(Escape)));
        }

        return builder.ToString();
    }

    private static string Escape(string value)
    {
        if (!value.Any(c => c == Separator || c == '"' || c == '\n' || c == '\r')) return value;
        return $"\"{value.Replace("\"", "\"\"")}\"";
    }
}
