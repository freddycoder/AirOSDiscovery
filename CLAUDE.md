# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A Blazor Server (.NET 10) LAN scanner that sweeps an IPv4 CIDR range and flags hosts running Ubiquiti AirOS. Single project, no test suite, no external NuGet dependencies — everything runs on the BCL (`System.Net.NetworkInformation.Ping`, `HttpClient`) plus the Bootstrap files vendored in `wwwroot/lib/`.

The UI language is French; log messages and code comments are mixed French/English. Match the surrounding language of whatever file you're editing. `README.md` documents the tool for end users (also in French) — keep its parameter defaults, signature list, and known-limitations section in sync when you change scanning behavior.

## Commands

```powershell
dotnet run                       # http profile → http://localhost:5123/airos-scan
dotnet run --launch-profile https  # → https://localhost:7184/airos-scan
dotnet build
```

Both launch profiles open the browser directly on `/airos-scan`, not `/`.

## Architecture

The whole app is one page (`Components/Pages/AirosScan.razor`) talking to one service (`Services/AirosScanner.cs`) through `IAirosScanner`, registered as **transient** in `Program.cs`.

**Scan flow.** `ScanAsync(cidr, options, progress, ct)` parses the CIDR into a network address + prefix (integer bit math, IPv4 only — IPv6 throws `NotSupportedException`), enumerates hosts skipping `.0` and the broadcast address, then fans out with a `SemaphoreSlim` capped at `ScanOptions.MaxConcurrency`. Per host it pings, then issues **both** an HTTP and an HTTPS GET, preferring the HTTPS diagnostics when that request produced a status code. Results are appended under `lock (report.Hosts)` and sorted by numeric IP at the end.

A failed ping does **not** skip the HTTP probes — that's deliberate (see the empty `if (!pingDiag.Success)` block), since AirOS units may drop ICMP but still serve their web UI.

**Detection.** `DetectAirOS` is signature-based, modeled on the WhatWeb AirOS plugin. Four independent signals, any one of which sets `IsAirOS`: an `AIROS_SESSIONID=<32 hex>` Set-Cookie, a `Location` redirect to `/cookiechecker?uri=/`, the literal string `AirOS` in the body, or the `cache_images` + `main_top.png` pair. Each match appends a human-readable string to `HostReport.Evidence`, which is what the results table renders — adding a signature means adding both the check and its evidence line.

**Why redirects are not followed.** `HttpClientHandler.AllowAutoRedirect = false` is load-bearing: the `/cookiechecker` redirect is itself a detection signal and disappears if the handler follows it. Certificate validation is likewise disabled on purpose (`DangerousAcceptAnyServerCertificateValidator`) because AirOS devices ship self-signed certs. Only the first `BodySnippetMaxChars` (4096) of the body is retained, so body-based signatures only fire on markers near the top of the page.

Note that `DoHttpAsync` constructs a fresh `HttpClientHandler`/`HttpClient` per probe rather than using `IHttpClientFactory` — with per-IP one-shot requests and `MaxConcurrency` throttling this is intentional isolation, not an oversight, but be aware of it if you change the concurrency model.

**Models** (`Models/ScanModels.cs`) are records. `HostReport.IsAirOS` is a settable property and `Evidence` is a mutable list, so the scanner mutates those two in place while using `with` expressions for the `Ping`/`Http` diagnostics. `ScanReport` is serialized straight to JSON for the export.

**Progress and cancellation.** The page passes an `IProgress<(int done, int total, string? ip)>`; the `Progress<T>` callback captures the Blazor sync context and calls `StateHasChanged()` per completed host. Cancel is a `CancellationTokenSource` on the page, and `OperationCanceledException` is swallowed in `StartScan`.

**JSON export** goes through `wwwroot/js/download.js`, which defines `globalThis.downloadText(filename, text)` and is loaded via a plain `<script>` tag in `Components/App.razor` (not an ES module), so it's callable by name from `IJSRuntime.InvokeVoidAsync`.
