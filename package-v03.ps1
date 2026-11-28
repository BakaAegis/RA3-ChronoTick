[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'dist/v0.3')
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$bin = (Resolve-Path -LiteralPath $BuildDirectory).Path
$out = (New-Item -ItemType Directory -Path $OutputDirectory -Force).FullName
$docs = @('LICENSE', 'README.md', 'README.en.md')
$dlls = @('CnCFpsUnlocker.dll', 'd3d9.dll')
$source = $docs + @(
    '.gitignore', 'build-release.ps1', 'package-v03.ps1',
    'dll/proxy.c', 'dll/release_pe.c', 'dll/release_pe.h',
    'src/Unlocker.cs', 'src/GridQueryFast.cs', 'src/ParticleProbe.cs', 'src/ParticleScanFast.cs',
    'src/ReleaseGrid.cs', 'src/TurboOccupancy.cs', 'src/TurboBatchProducer.cs', 'src/TurboPairArena.cs',
    'src/LanStartHold.cs', 'src/LanNativeAdmission.cs', 'src/LanControl.cs',
    'src/LanNativeRoom.cs', 'src/LanAutoRuntime.cs', 'tools/release_pe_check.c'
)

function Assert-RegularFile([string]$Path) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Not an ordinary file: $Path"
    }
}

foreach ($file in $source) { Assert-RegularFile (Join-Path $PSScriptRoot $file) }
foreach ($file in $dlls) { Assert-RegularFile (Join-Path $bin $file) }
$managed = [Convert]::ToHexString([IO.File]::ReadAllBytes((Join-Path $bin 'CnCFpsUnlocker.dll')))
foreach ($marker in 'RA3LanAuto.config', 'RA3LanAuto.drop-committed') {
    $hasMarker = $managed.Contains([Convert]::ToHexString([Text.Encoding]::Unicode.GetBytes($marker)))
    if ($hasMarker -ne ($marker -eq 'RA3LanAuto.config')) { throw 'Expected the public -V03 DLL.' }
}

function Write-ReleaseArchive([string]$Name, [string[]]$Files) {
    $path = Join-Path $out $Name
    $temp = Join-Path $out "$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        $zip = [IO.Compression.ZipFile]::Open($temp, [IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($file in $Files) {
                $root = if ($dlls -contains $file) { $bin } else { $PSScriptRoot }
                $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $root $file), $file)
            }
        } finally { $zip.Dispose() }
        $zip = [IO.Compression.ZipFile]::OpenRead($temp)
        try {
            if ($zip.Entries.Count -ne $Files.Count -or (Compare-Object $Files $zip.Entries.FullName)) {
                throw "Unexpected ZIP contents: $Name"
            }
        } finally { $zip.Dispose() }
        [IO.File]::Move($temp, $path, $true)
        Get-FileHash -LiteralPath $path
    } finally {
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
}

Write-ReleaseArchive 'RA3-ChronoTick-v0.3-windows-x86.zip' ($docs + $dlls)
Write-ReleaseArchive 'RA3-ChronoTick-v0.3-source.zip' $source
