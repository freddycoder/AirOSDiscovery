using AirOSDiscovery.Models;
using System.Text.Json;

namespace AirOSDiscovery.Services;

public interface IDeviceNotes
{
    Task<string?> GetAsync(HostReport host, CancellationToken ct = default);
    Task SetAsync(HostReport host, string? note, CancellationToken ct = default);
    Task ApplyAsync(ScanReport report, CancellationToken ct = default);
}

/// <summary>
/// Étiquettes libres saisies par le technicien (site, poteau, client). Indexées par adresse MAC
/// quand elle est connue, elles suivent l'équipement d'un balayage à l'autre même s'il change d'IP.
/// </summary>
public class DeviceNotes : IDeviceNotes
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    private readonly ILogger<DeviceNotes> _logger;
    private readonly string _path;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private Dictionary<string, string>? _notes;

    public DeviceNotes(ILogger<DeviceNotes> logger, IConfiguration configuration)
    {
        _logger = logger;
        _path = Path.Combine(AppPaths.ResolveDataDirectory(configuration), "annotations.json");
    }

    public async Task<string?> GetAsync(HostReport host, CancellationToken ct = default)
    {
        var notes = await LoadAsync(ct);
        return notes.TryGetValue(ScanComparer.KeyFor(host), out var note) ? note : null;
    }

    public async Task SetAsync(HostReport host, string? note, CancellationToken ct = default)
    {
        var key = ScanComparer.KeyFor(host);

        await _gate.WaitAsync(ct);
        try
        {
            _notes ??= await ReadAsync(ct);

            if (string.IsNullOrWhiteSpace(note)) _notes.Remove(key);
            else _notes[key] = note.Trim();

            host.Note = string.IsNullOrWhiteSpace(note) ? null : note.Trim();

            await using var stream = File.Create(_path);
            await JsonSerializer.SerializeAsync(stream, _notes, Json, ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Impossible d'enregistrer l'annotation de {Key}.", key);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task ApplyAsync(ScanReport report, CancellationToken ct = default)
    {
        var notes = await LoadAsync(ct);
        if (notes.Count == 0) return;

        foreach (var host in report.Hosts)
        {
            if (notes.TryGetValue(ScanComparer.KeyFor(host), out var note)) host.Note = note;
        }
    }

    private async Task<Dictionary<string, string>> LoadAsync(CancellationToken ct)
    {
        if (_notes is not null) return _notes;

        await _gate.WaitAsync(ct);
        try
        {
            return _notes ??= await ReadAsync(ct);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<Dictionary<string, string>> ReadAsync(CancellationToken ct)
    {
        try
        {
            if (!File.Exists(_path)) return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            await using var stream = File.OpenRead(_path);
            var loaded = await JsonSerializer.DeserializeAsync<Dictionary<string, string>>(stream, Json, ct);
            return new Dictionary<string, string>(loaded ?? new(), StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Annotations illisibles : {Path}", _path);
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }
    }
}
