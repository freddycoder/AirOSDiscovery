using AirOSDiscovery.Models;
using System.Text.RegularExpressions;

namespace AirOSDiscovery.Services;

/// <summary>Éléments dont dispose le registre pour se prononcer sur un hôte.</summary>
public record SignatureContext(HttpDiagnostics Http, string? Mac, string? Vendor, DiscoveredDevice? Discovery);

/// <summary>Verdict du registre : le produit reconnu et les preuves qui l'ont désigné.</summary>
public record DetectionResult(string? Product, bool IsAirOS, List<string> Evidence);

/// <summary>
/// Registre déclaratif des signatures de détection. Chaque règle porte le produit qu'elle désigne,
/// la preuve lisible ajoutée au rapport et son poids : ajouter une signature revient à ajouter une
/// ligne, la preuve suivant automatiquement.
///
/// Les signatures AirOS sont reprises du greffon AirOS de WhatWeb ; les autres constructeurs sont
/// couverts pour qu'un technicien identifie l'ensemble de ce qu'il croise sur un réseau de diffusion
/// plutôt que de voir « Non » en face d'un équipement bien vivant.
/// </summary>
public static class DeviceSignatures
{
    public const string AirOs = "AirOS";

    private const int Strong = 3;
    private const int Weak = 1;

    private static readonly Regex AirosSessionCookie =
        new(@"AIROS_SESSIONID=[a-f0-9]{32}", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Codes de plateforme présents en tête du firmware AirOS (« XM.ar7240.v5.6.15… »).</summary>
    private static readonly Regex AirosPlatform =
        new(@"^(XM|XW|XC|XS|WA|TI|SW|AF|AG)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private record Rule(string Product, string Evidence, int Weight, Func<SignatureContext, bool> Matches)
    {
        /// <summary>Un produit générique nomme le fabricant sans identifier le logiciel embarqué.</summary>
        public bool IsGeneric => Product.Contains("indéterminé");
    }

    private static readonly Rule[] Rules =
    [
        // --- AirOS ---
        new(AirOs, "Set-Cookie contient AIROS_SESSIONID", Strong,
            c => Header(c, "Set-Cookie").Any(v => AirosSessionCookie.IsMatch(v))),

        new(AirOs, "Location redirige vers /cookiechecker?uri=/", Strong,
            c => Contains(c.Http.RedirectLocation, "/cookiechecker?uri=/")),

        new(AirOs, "Body contient 'AirOS'", Strong,
            c => Contains(c.Http.BodySnippet, "AirOS")),

        new(AirOs, "Body contient la séquence cache_images([...main_top.png...])", Strong,
            c => Contains(c.Http.BodySnippet, "cache_images") && Contains(c.Http.BodySnippet, "main_top.png")),

        new(AirOs, "Découverte Ubiquiti : firmware de plateforme AirOS", Strong,
            c => c.Discovery?.Platform is { } p && AirosPlatform.IsMatch(p)),

        // --- Autres logiciels Ubiquiti ---
        new("UniFi", "Body contient 'UniFi'", Strong,
            c => Contains(c.Http.BodySnippet, "UniFi")),

        new("UniFi", "Set-Cookie contient un jeton de session UniFi", Strong,
            c => Header(c, "Set-Cookie").Any(v => Contains(v, "unifises") || Contains(v, "UBIC_AUTH"))),

        new("EdgeOS", "Body contient 'EdgeOS' ou 'EdgeMAX'", Strong,
            c => Contains(c.Http.BodySnippet, "EdgeOS") || Contains(c.Http.BodySnippet, "EdgeMAX")),

        // --- MikroTik ---
        new("RouterOS", "Body contient 'RouterOS'", Strong,
            c => Contains(c.Http.BodySnippet, "RouterOS")),

        new("RouterOS", "Body contient 'MikroTik'", Strong,
            c => Contains(c.Http.BodySnippet, "MikroTik")),

        new("RouterOS", "Location redirige vers l'interface Webfig", Strong,
            c => Contains(c.Http.RedirectLocation, "/webfig/")),

        new("RouterOS", "En-tête Server annonce MikroTik", Strong,
            c => Header(c, "Server").Any(v => Contains(v, "Mikrotik"))),

        // --- Cambium ---
        new("Cambium", "Body contient 'Cambium'", Strong,
            c => Contains(c.Http.BodySnippet, "Cambium")),

        new("Cambium", "Body contient 'cnPilot' ou 'cnMaestro'", Strong,
            c => Contains(c.Http.BodySnippet, "cnPilot") || Contains(c.Http.BodySnippet, "cnMaestro")),

        // --- TP-Link ---
        new("TP-Link Pharos", "Body contient 'Pharos'", Strong,
            c => Contains(c.Http.BodySnippet, "Pharos")),

        new("TP-Link Pharos", "Body contient 'TP-LINK'", Strong,
            c => Contains(c.Http.BodySnippet, "TP-LINK")),

        // --- Signaux fabricant, indépendants du HTTP ---
        new("Ubiquiti (modèle indéterminé)", "Répond au protocole de découverte Ubiquiti (UDP 10001)", Strong,
            c => c.Discovery is not null),

        new("Ubiquiti (modèle indéterminé)", "Adresse MAC dans une plage OUI Ubiquiti", Weak,
            c => c.Vendor == OuiRegistry.Ubiquiti),

        new("MikroTik (modèle indéterminé)", "Adresse MAC dans une plage OUI MikroTik", Weak,
            c => c.Vendor == OuiRegistry.MikroTik),

        new("Cambium (modèle indéterminé)", "Adresse MAC dans une plage OUI Cambium", Weak,
            c => c.Vendor == OuiRegistry.Cambium),
    ];

    public static DetectionResult Detect(SignatureContext context)
    {
        var matched = Rules.Where(r => SafeMatch(r, context)).ToList();
        if (matched.Count == 0) return new DetectionResult(null, false, []);

        // Un produit précis l'emporte toujours sur la simple identification du fabricant ; à
        // spécificité égale, c'est le total des poids qui départage.
        var product = matched
            .GroupBy(r => r.Product)
            .OrderBy(g => g.First().IsGeneric)
            .ThenByDescending(g => g.Sum(r => r.Weight))
            .ThenBy(g => g.Key)
            .First().Key;

        // Les preuves du produit retenu d'abord, puis celles qui pointaient ailleurs : elles
        // expliquent pourquoi le verdict n'est pas plus précis.
        var evidence = matched
            .OrderBy(r => r.Product == product ? 0 : 1)
            .Select(r => r.Product == product ? r.Evidence : $"{r.Evidence} (indice {r.Product})")
            .Distinct()
            .ToList();

        return new DetectionResult(product, product == AirOs, evidence);
    }

    private static bool SafeMatch(Rule rule, SignatureContext context)
    {
        try
        {
            return rule.Matches(context);
        }
        catch (Exception)
        {
            // Une règle défaillante ne doit pas faire échouer le diagnostic complet d'un hôte.
            return false;
        }
    }

    private static string[] Header(SignatureContext context, string name)
        => context.Http.Headers.TryGetValue(name, out var values) ? values : [];

    private static bool Contains(string? haystack, string needle)
        => !string.IsNullOrEmpty(haystack) && haystack.Contains(needle, StringComparison.OrdinalIgnoreCase);
}
