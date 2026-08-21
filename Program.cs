using AirOSDiscovery.Components;
using AirOSDiscovery.Models;
using AirOSDiscovery.Services;
using System.Diagnostics;

// Publié en fichier unique, l'assemblage d'entrée n'a pas d'emplacement sur le disque : c'est un
// détecteur fiable de ce mode. La racine de contenu est alors ancrée au dossier de l'exécutable,
// sans quoi un raccourci dont le « Démarrer dans » diffère empêcherait de trouver appsettings.json.
#pragma warning disable IL3000 // La chaîne vide en fichier unique est précisément le signal recherché.
var publishedSingleFile = string.IsNullOrEmpty(System.Reflection.Assembly.GetEntryAssembly()?.Location);
#pragma warning restore IL3000

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = publishedSingleFile ? AppContext.BaseDirectory : null
});

// Lancé en exécutable publié, le projet ne bénéficie plus de launchSettings.json : ni adresse
// d'écoute, ni ouverture du navigateur. On les rétablit ici, en n'écoutant que sur la boucle
// locale — l'outil balaie le réseau, il n'a aucune raison d'y être exposé.
var configuredUrls = builder.Configuration["urls"] ?? Environment.GetEnvironmentVariable("ASPNETCORE_URLS");
if (string.IsNullOrWhiteSpace(configuredUrls))
{
    configuredUrls = builder.Configuration["Server:Url"] ?? "http://127.0.0.1:5123";
    builder.WebHost.UseUrls(configuredUrls);
}

var httpsConfigured = configuredUrls.Contains("https", StringComparison.OrdinalIgnoreCase);

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

builder.Services.Configure<ScanDefaults>(builder.Configuration.GetSection("Scan"));

builder.Services.AddTransient<IUbiquitiDiscovery, UbiquitiDiscovery>();
builder.Services.AddTransient<IAirosScanner, AirosScanner>();

// L'historique et les annotations sont un état partagé du poste, adossé à un fichier : un
// singleton évite que deux onglets écrivent en même temps.
builder.Services.AddSingleton<IScanHistory, ScanHistory>();
builder.Services.AddSingleton<IDeviceNotes, DeviceNotes>();

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    if (httpsConfigured) app.UseHsts();
}

app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);

// Sans point d'écoute HTTPS, la redirection ne peut aboutir et ASP.NET journalise un
// avertissement à chaque requête : on ne l'active que lorsqu'elle a un sens.
if (httpsConfigured) app.UseHttpsRedirection();

app.UseAntiforgery();

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

if (!app.Environment.IsDevelopment() && app.Configuration.GetValue("Server:LaunchBrowser", true))
{
    app.Lifetime.ApplicationStarted.Register(() => OpenBrowser(app, configuredUrls));
}

app.Run();

static void OpenBrowser(WebApplication app, string urls)
{
    var address = urls.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
        .FirstOrDefault()?
        .Replace("0.0.0.0", "127.0.0.1")
        .Replace("[::]", "127.0.0.1")
        .Replace("*", "127.0.0.1");

    if (string.IsNullOrWhiteSpace(address)) return;

    try
    {
        Process.Start(new ProcessStartInfo($"{address.TrimEnd('/')}/airos-scan") { UseShellExecute = true });
    }
    catch (Exception ex)
    {
        // Poste sans navigateur associé : l'adresse reste affichée dans la console.
        app.Logger.LogWarning(ex, "Ouverture du navigateur impossible. Ouvrez {Address}/airos-scan manuellement.",
            address.TrimEnd('/'));
    }
}
