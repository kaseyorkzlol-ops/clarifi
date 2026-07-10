$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$extension = Join-Path $root "clarifi-extension"
$zip = Join-Path $root "clarifi-extension.zip"
$public = Join-Path $root "public"
$publicZip = Join-Path $public "clarifi-extension.zip"

if (Test-Path $zip) {
  Remove-Item -LiteralPath $zip -Force
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$extensionRoot = (Resolve-Path -LiteralPath $extension).Path
$files = Get-ChildItem -LiteralPath $extensionRoot -Recurse -File |
  Where-Object {
    $relative = $_.FullName.Substring($extensionRoot.Length).TrimStart('\', '/')
    $entryName = $relative -replace '\\', '/'
    $entryName -notmatch '^(?:tests|fixtures|scripts|docs)/' -and
      $entryName -notmatch '(^|/)README(?:_BETA)?\.md$' -and
      $entryName -notmatch '^icons/icon(?:16|48|128)\.svg$'
  } |
  Sort-Object FullName

$archive = [System.IO.Compression.ZipFile]::Open($zip, [System.IO.Compression.ZipArchiveMode]::Create)
try {
  foreach ($file in $files) {
    $relative = $file.FullName.Substring($extensionRoot.Length).TrimStart('\', '/')
    $entryName = $relative -replace '\\', '/'
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, $entryName, [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
  }
} finally {
  $archive.Dispose()
}

New-Item -ItemType Directory -Force -Path $public | Out-Null
Copy-Item -Force -Path $zip -Destination $publicZip
Write-Host "Created $zip"
Write-Host "Copied $publicZip"
