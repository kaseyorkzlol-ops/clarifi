$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$extension = Join-Path $root "clarifi-extension"
$zip = Join-Path $root "clarifi-extension.zip"
$public = Join-Path $root "public"
$publicZip = Join-Path $public "clarifi-extension.zip"

if (Test-Path $zip) {
  Remove-Item -LiteralPath $zip -Force
}

Compress-Archive -Path (Join-Path $extension "*") -DestinationPath $zip -Force
New-Item -ItemType Directory -Force -Path $public | Out-Null
Copy-Item -Force -Path $zip -Destination $publicZip
Write-Host "Created $zip"
Write-Host "Copied $publicZip"
