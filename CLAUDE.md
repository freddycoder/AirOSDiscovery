# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A Blazor Server (.NET 10) LAN scanner that sweeps an IPv4 CIDR range and flags hosts running
Ubiquiti AirOS. Single project, no test suite, no external NuGet dependencies — everything runs on
the BCL (`Ping`, `TcpClient`, `UdpClient`, `HttpClient`, one `SendARP` P/Invoke) plus the Bootstrap
files vendored in `wwwroot/lib/`.

The UI language is French; log messages and code comments are French. Match the surrounding
language of whatever file you're editing. `README.md` documents the tool for end users (also in
French) — keep its parameter defaults, signature table, and known-limitations section in sync when
you change scanning behaviour.

## Commands

```powershell
dotnet run                          # http profile → http://localhost:5123/airos-scan
dotnet run --launch-profile https   # → https://localhost:7184/airos-scan
dotnet build -c Release --warnaserror
.\publier.ps1                       # self-contained single-file exe + zip under publish/
```

Both launch profiles open the browser directly on `/airos-scan`, not `/`.

## Architecture

Two pages (`Components/Pages/AirosScan.razor`, `History.razor`) share one results component
(`Components/Shared/HostTable.razor`). `Services/AirosScanner.cs` orchestrates; the rest of
`Services/` holds one focused concern each. All services are registered in `Program.cs` — the
scanner and discovery as **transient**, `IScanHistory` and `IDeviceNotes` as **singletons**
because they own file-backed state.

**Scan flow.** `ScanAsync(cidr, options, progress, ct)` validates the CIDR via `CidrRange.TryParse`
(throws `ArgumentException` carrying a user-facing French message), runs the Ubiquiti broadcast
discovery once, then fans out over the hosts with a `SemaphoreSlim` capped at
`ScanOptions.MaxConcurrency`. Per host: ping → TCP probe → HTTP/HTTPS → MAC → signature registry.

**The TCP probe is the reachability gate, not the ping.** A failed ping never skips anything —
AirOS units drop ICMP but serve their web UI. But if the TCP probe finds neither 80 nor 443 open,
the HTTP probes are skipped: they could only time out. That's what takes a `/24` from minutes to
about five seconds. Ping is kept because its round-trip time is diagnostically useful.

**Cancellation never throws to the caller.** Each per-host task swallows `OperationCanceledException`
itself, so `Task.WhenAll` completes and `ScanAsync` returns a *partial* report with
`Cancelled = true` and `PlannedHostCount` recording what was intended. Do not reintroduce a
`throw` here — the page relies on getting results back.

**Detection** lives in `Services/DeviceSignatures.cs`, a declarative `Rule[]`. Each rule carries a
product name, the human-readable evidence line, a weight (`Strong`/`Weak`) and a predicate over
`SignatureContext` (HTTP diagnostics + MAC + vendor + discovery reply). Adding a signature is one
array entry. Product resolution prefers a **specific** product over a generic vendor-only label
(`"… (modèle indéterminé)"`, identified by that substring), then falls back to total weight.
`IsAirOS` is exactly `Product == "AirOS"`.

**Why redirects are not followed.** `AllowAutoRedirect = false` is load-bearing: the
`/cookiechecker` redirect is itself a detection signal and disappears if the handler follows it.
Certificate validation is disabled and TLS 1.0/1.1 explicitly enabled (with a `SYSLIB0039`
suppression) because AirOS 5.x ships self-signed certs and ancient TLS. Only the first
`BodySnippetMaxChars` (4096) of the body is retained, so body-based signatures only fire on markers
near the top of the page.

**One shared `SocketsHttpHandler`** for the whole process, with per-request timeouts driven by a
linked `CancellationTokenSource` rather than `HttpClient.Timeout`. The previous per-probe handler
gave every request its own connection pool and exhausted ephemeral ports on wider ranges — do not
go back to constructing handlers per probe.

**Ubiquiti discovery** (`UbiquitiDiscovery.cs`) sends v1 and v2 request datagrams to
255.255.255.255 and each interface's directed broadcast on UDP 10001, three salvos across the
listen window, and parses the TLV reply (type, big-endian length, value). It yields MAC, hostname,
model, firmware and the platform code (`XM`, `XW`, …) that the AirOS firmware rule keys on. It is
best-effort: any failure logs a warning and the CIDR sweep proceeds.

**MAC resolution** (`MacLookup.cs`) uses `SendARP` on Windows and parses `arp -an` elsewhere. It is
attempted **only** for hosts that responded and **only** for IPs inside a directly connected
segment — otherwise the ARP request blocks for its own timeout on every empty address.

**Models** (`Models/ScanModels.cs`) are records. `HostReport` mutates `IsAirOS`, `Product`, `Mac`,
`Vendor`, `Hostname`, `Model`, `Firmware` and `Note` in place while using `with` expressions for
the `Ping`/`Tcp`/`Http` diagnostics. Computed properties (`Responded`, `IsDetected`, `AdminUrl`,
`DetectedCount`) are serialized into the export on purpose and ignored on deserialization.

**Progress and live results.** `IProgress<ScanProgress>` carries the finished `HostReport`, and the
page inserts it into a sorted list so results appear during the sweep. Rendering is throttled to
150 ms, forced whenever a device is recognised or the sweep ends — one render per host saturates
the circuit on a full range.

**Persistence.** `ScanHistory` writes one JSON file per scan under
`%LOCALAPPDATA%\AirOSDiscovery\scans` (overridable via the `DataDirectory` config key), keeping the
50 most recent. `ScanId` is `yyyyMMdd-HHmmss-fff` precisely so it doubles as a filename.
`DeviceNotes` keys annotations by MAC (falling back to `ip:<address>`), which is also the key
`ScanComparer` uses to track a device across scans.

**Exports** go through `wwwroot/js/download.js`, which defines `globalThis.downloadText(filename,
text, mime)` and `globalThis.copyText(text)`. It is loaded via a plain `<script>` tag in
`Components/App.razor` (not an ES module), so both are callable by name from `IJSRuntime`. The CSV
carries a U+FEFF BOM and uses `;` — without both, Excel in a French locale mangles it.

## Delivery

The published artefact is a **self-contained single-file executable**; the technician double-clicks
it and the browser opens. The publish properties in `AirOSDiscovery.csproj` are conditioned on
`'$(RuntimeIdentifier)' != ''` so plain `dotnet build`/`dotnet run` are unaffected.

Three things in `Program.cs` exist only because `launchSettings.json` does not apply to a published
exe, and all three are load-bearing:

- The content root is pinned to `AppContext.BaseDirectory` when running single-file (detected by
  `Assembly.GetEntryAssembly()?.Location` being empty, with an `IL3000` suppression), otherwise a
  shortcut with a different working directory cannot find `appsettings.json`.
- The listen address defaults to `http://127.0.0.1:5123` — loopback only, since this is a network
  scanner and has no business being reachable.
- `UseHttpsRedirection`/`UseHsts` are applied **only** when an HTTPS endpoint is actually
  configured; otherwise ASP.NET logs a "failed to determine the https port" warning per request.

`PublishTrimmed` stays `false`: Blazor resolves components reflectively and trimming breaks
rendering in ways that are hard to diagnose. `.github/workflows/release.yml` publishes `win-x64`
and `linux-x64` on a `v*` tag and attaches the archives to the GitHub release.
