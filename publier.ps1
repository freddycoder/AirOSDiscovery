<#
.SYNOPSIS
    Produit l'exécutable autonome à remettre aux techniciens.

.DESCRIPTION
    Publie l'application en fichier unique, sans dépendance au runtime .NET, et range le résultat
    dans une archive prête à être copiée sur une clé ou envoyée par courriel.

.EXAMPLE
    .\publier.ps1
    .\publier.ps1 -Runtime linux-x64
#>
[CmdletBinding()]
param(
    [string]$Runtime = 'win-x64',
    [string]$Output = 'publish'
)

$ErrorActionPreference = 'Stop'

$root = $PSScriptRoot
$target = Join-Path $root "$Output/$Runtime"

Write-Host "Publication pour $Runtime..." -ForegroundColor Cyan
dotnet publish (Join-Path $root 'AirOSDiscovery.csproj') -c Release -r $Runtime -o $target

$archive = Join-Path $root "$Output/AirOSDiscovery-$Runtime.zip"
if (Test-Path $archive) { Remove-Item $archive }
Compress-Archive -Path "$target/*" -DestinationPath $archive

$exe = Get-ChildItem $target -Filter 'AirOSDiscovery*' |
    Where-Object { $_.Extension -in '.exe', '' } |
    Select-Object -First 1

Write-Host ''
Write-Host "Exécutable : $($exe.FullName)" -ForegroundColor Green
Write-Host "Archive    : $archive" -ForegroundColor Green
Write-Host ''
Write-Host "Le technicien décompresse l'archive et lance l'exécutable ; le navigateur s'ouvre seul."
