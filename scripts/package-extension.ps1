$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$extension = Join-Path $root "clarifi-extension"
$zip = Join-Path $root "clarifi-extension.zip"
$public = Join-Path $root "public"
$publicZip = Join-Path $public "clarifi-extension.zip"

if (Test-Path $zip) {
  Remove-Item -LiteralPath $zip -Force
}

$packageItems = @(
  "manifest.json",
  "background.js",
  "blocklist-policy.js",
  "content.js",
  "scoring.js",
  "popup.html",
  "popup.css",
  "popup.js",
  "onboarding.html",
  "onboarding.css",
  "onboarding.js",
  "beta-privacy.html",
  "beta-privacy.css",
  "README_BETA.md",
  "data",
  "icons",
  "vendor"
) | ForEach-Object { Join-Path $extension $_ }

$missingItems = $packageItems | Where-Object { -not (Test-Path -LiteralPath $_) }
if ($missingItems) {
  throw "Missing extension package item(s): $($missingItems -join ', ')"
}

Compress-Archive -Path $packageItems -DestinationPath $zip -Force
New-Item -ItemType Directory -Force -Path $public | Out-Null
Copy-Item -Force -Path $zip -Destination $publicZip
Write-Host "Created $zip"
Write-Host "Copied $publicZip"
