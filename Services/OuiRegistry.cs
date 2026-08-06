namespace AirOSDiscovery.Services;

/// <summary>
/// Correspondance entre le préfixe OUI d'une adresse MAC et le fabricant.
///
/// La liste vise les constructeurs rencontrés sur un réseau de diffusion sans fil ; elle n'est
/// volontairement pas exhaustive, l'IEEE en attribuant plusieurs dizaines par constructeur. Une MAC
/// inconnue n'empêche aucune détection : elle prive seulement le rapport du nom du fabricant.
/// </summary>
public static class OuiRegistry
{
    public const string Ubiquiti = "Ubiquiti";
    public const string MikroTik = "MikroTik";
    public const string Cambium = "Cambium Networks";

    private static readonly Dictionary<string, string> Vendors = Build();

    /// <summary>Fabricant correspondant au préfixe de la MAC, ou null s'il n'est pas répertorié.</summary>
    public static string? Lookup(string? mac)
    {
        var normalized = MacLookup.Normalize(mac);
        if (normalized is null) return null;
        return Vendors.TryGetValue(normalized[..8], out var vendor) ? vendor : null;
    }

    public static bool IsUbiquiti(string? mac) => Lookup(mac) == Ubiquiti;

    private static Dictionary<string, string> Build()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        Add(map, Ubiquiti,
            "00:15:6D", "00:27:22", "04:18:D6", "0C:EA:14", "18:E8:29", "24:5A:4C", "24:A4:3C",
            "28:70:4E", "44:D9:E7", "48:2F:6B", "60:22:32", "68:72:51", "68:D7:9A", "70:A7:41",
            "74:83:C2", "74:AC:B9", "78:45:58", "78:8A:20", "80:2A:A8", "94:2A:6F", "9C:05:D6",
            "AC:8B:A9", "B4:FB:E4", "D0:21:F9", "DC:9F:DB", "E0:63:DA", "E4:38:83", "F0:9F:C2",
            "FC:EC:DA");

        Add(map, MikroTik,
            "00:0C:42", "08:55:31", "18:FD:74", "2C:C8:1B", "48:8F:5A", "4C:5E:0C", "64:D1:54",
            "6C:3B:6B", "74:4D:28", "B8:69:F4", "C4:AD:34", "CC:2D:E0", "D4:CA:6D", "DC:2C:6E",
            "E4:8D:8C");

        Add(map, Cambium,
            "00:04:56", "00:0F:8F", "58:C1:7A");

        return map;
    }

    private static void Add(Dictionary<string, string> map, string vendor, params string[] prefixes)
    {
        foreach (var prefix in prefixes) map[prefix] = vendor;
    }
}
