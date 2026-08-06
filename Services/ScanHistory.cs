using AirOSDiscovery.Models;
using System.Text.Json;

namespace AirOSDiscovery.Services;

public interface IScanHistory
{
    string DataDirectory { get; }
    Task SaveAsync(ScanReport report, CancellationToken ct = default);
    Task<List<ScanSummary>> ListAsync(CancellationToken ct = default);
    Task<ScanReport?> LoadAsync(string scanId, CancellationToken ct = default);
    Task<ScanReport?> LoadPreviousAsync(string cidr, string excludeScanId, CancellationToken ct = default);
    Task DeleteAsync(string scanId, CancellationToken ct = default);
}

/// <summary>
/// Historique des balayages, stocké en fichiers JSON sur le poste. Permet de répondre à « qu'est-ce
/// qui a changé depuis la dernière fois » sans base de données ni service à installer.
/// </summary>
public class ScanHistory : IScanHistory
{
    /// <summary>Nombre de rapports conservés ; au-delà, les plus anciens sont supprimés.</summary>
    private const int RetainedScans = 50;

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    private readonly ILogger<ScanHistory> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public string DataDirectory { get; }

    public ScanHistory(ILogger<ScanHistory> logger, IConfiguration configuration)
    {
        _logger = logger;
        DataDirectory = AppPaths.ResolveDataDirectory(configuration);
        Directory.CreateDirectory(ScansDirectory);
    }

    private string ScansDirectory => Path.Combine(DataDirectory, "scans");

    private string PathFor(string scanId) => Path.Combine(ScansDirectory, $"{Sanitize(scanId)}.json");

    public async Task SaveAsync(ScanReport report, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        try
        {
            Directory.CreateDirectory(ScansDirectory);
            await using var stream = File.Create(PathFor(report.ScanId));
            await JsonSerializer.SerializeAsync(stream, report, Json, ct);

            Prune();
            _logger.LogInformation("Rapport {ScanId} enregistré dans {Directory}.", report.ScanId, ScansDirectory);
        }
        catch (Exception ex)
        {
            // L'historique est un confort : son échec ne doit jamais faire perdre le scan en cours.
            _logger.LogWarning(ex, "Impossible d'enregistrer le rapport {ScanId}.", report.ScanId);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<List<ScanSummary>> ListAsync(CancellationToken ct = default)
    {
        var summaries = new List<ScanSummary>();
        if (!Directory.Exists(ScansDirectory)) return summaries;

        foreach (var file in Directory.EnumerateFiles(ScansDirectory, "*.json"))
        {
            var report = await ReadAsync(file, ct);
            if (report is null) continue;

            summaries.Add(new ScanSummary(
                report.ScanId, report.Cidr, report.StartedAt,
                report.Hosts.Count, report.DetectedCount, report.Cancelled));
        }

        return summaries.OrderByDescending(s => s.StartedAt).ToList();
    }

    public Task<ScanReport?> LoadAsync(string scanId, CancellationToken ct = default)
        => ReadAsync(PathFor(scanId), ct);

    public async Task<ScanReport?> LoadPreviousAsync(string cidr, string excludeScanId, CancellationToken ct = default)
    {
        var candidate = (await ListAsync(ct))
            .Where(s => s.Cidr == cidr && s.ScanId != excludeScanId)
            .OrderByDescending(s => s.StartedAt)
            .FirstOrDefault();

        return candidate is null ? null : await LoadAsync(candidate.ScanId, ct);
    }

    public Task DeleteAsync(string scanId, CancellationToken ct = default)
    {
        try
        {
            var path = PathFor(scanId);
            if (File.Exists(path)) File.Delete(path);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Impossible de supprimer le rapport {ScanId}.", scanId);
        }
        return Task.CompletedTask;
    }

    private async Task<ScanReport?> ReadAsync(string path, CancellationToken ct)
    {
        try
        {
            if (!File.Exists(path)) return null;
            await using var stream = File.OpenRead(path);
            return await JsonSerializer.DeserializeAsync<ScanReport>(stream, Json, ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Rapport illisible : {Path}", path);
            return null;
        }
    }

    private void Prune()
    {
        var files = Directory.EnumerateFiles(ScansDirectory, "*.json")
            .OrderByDescending(f => f)
            .Skip(RetainedScans)
            .ToList();

        foreach (var file in files)
        {
            try { File.Delete(file); }
            catch (Exception ex) { _logger.LogDebug(ex, "Purge impossible pour {Path}", file); }
        }
    }

    private static string Sanitize(string scanId)
        => string.Concat(scanId.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '-' : c));
}

/// <summary>Emplacement des données du poste, en dehors du répertoire d'installation.</summary>
public static class AppPaths
{
    public static string ResolveDataDirectory(IConfiguration configuration)
    {
        var configured = configuration["DataDirectory"];
        var directory = string.IsNullOrWhiteSpace(configured)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "AirOSDiscovery")
            : Path.GetFullPath(configured);

        Directory.CreateDirectory(directory);
        return directory;
    }
}
