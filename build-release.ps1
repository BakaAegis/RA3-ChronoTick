[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'dist/v0.1/bin'),
    [string]$VcVars32,
    [switch]$BuildNativeCheck,
    [switch]$Turbo,
    [switch]$TurboLan,
    [switch]$TurboSnapshot,
    [switch]$LanHold,
    [switch]$LanAuto,
    [switch]$V03
)

$ErrorActionPreference = 'Stop'
if (($TurboLan -or $TurboSnapshot -or $LanHold -or $LanAuto) -and !$PSBoundParameters.ContainsKey('OutputDirectory')) {
    throw 'Turbo trial builds require an explicit local output directory.'
}
if ($TurboLan -and $TurboSnapshot) { throw 'Build Turbo LAN and Turbo Snapshot separately.' }
if ($Turbo -and ($TurboLan -or $TurboSnapshot)) { throw 'Build public Turbo separately from local trials.' }
if ($LanHold -and ($Turbo -or $TurboLan -or $TurboSnapshot)) { throw 'Build LAN Hold separately.' }
if ($LanAuto -and ($Turbo -or $TurboLan -or $TurboSnapshot -or $LanHold)) { throw 'Build LAN Auto separately.' }
if ($V03 -and ($Turbo -or $TurboLan -or $TurboSnapshot -or $LanHold -or $LanAuto)) {
    throw 'Build v0.3 separately from legacy and local trial builds.'
}
if ($V03 -and !$PSBoundParameters.ContainsKey('OutputDirectory')) {
    $OutputDirectory = Join-Path $PSScriptRoot 'dist/v0.3/bin'
}
if ($Turbo -and !$PSBoundParameters.ContainsKey('OutputDirectory')) {
    $OutputDirectory = Join-Path $PSScriptRoot 'dist/v0.2/bin'
}
$output = [IO.Path]::GetFullPath($OutputDirectory)
$null = New-Item -ItemType Directory -Path $output -Force
if (!$VcVars32) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $install = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($install) { $VcVars32 = Join-Path $install 'VC/Auxiliary/Build/vcvars32.bat' }
    }
}
if (!$VcVars32 -or !(Test-Path -LiteralPath $VcVars32 -PathType Leaf)) {
    throw 'Install the Visual Studio x86 C++ build tools or pass -VcVars32.'
}

$csc = Join-Path $env:WINDIR 'Microsoft.NET/Framework/v4.0.30319/csc.exe'
$names = @('Unlocker', 'GridQueryFast', 'ParticleProbe', 'ParticleScanFast', 'ReleaseGrid')
$managedDefines = '/define:RA3_V01_RELEASE'
$nativeDefines = '/DRA3_V01_RELEASE'
if ($Turbo -or $TurboLan -or $TurboSnapshot -or $LanAuto -or $V03) {
    $names += 'TurboOccupancy', 'TurboBatchProducer', 'TurboPairArena'
    $managedDefines += ',RA3_V02_TURBO'
    $nativeDefines += ' /DRA3_V02_TURBO'
}
if ($TurboLan) {
    $managedDefines += ',RA3_TURBO_LAN'
    $nativeDefines += ' /DRA3_TURBO_LAN'
}
if ($TurboSnapshot) { $nativeDefines += ' /DRA3_TURBO_COPY' }
if ($LanHold) {
    $names += 'LanStartHold'
    $managedDefines += ',RA3_LAN_HOLD'
    $nativeDefines += ' /DRA3_LAN_HOLD'
}
if ($LanAuto -or $V03) {
    $names += 'LanStartHold', 'LanNativeAdmission', 'LanControl', 'LanNativeRoom', 'LanAutoRuntime'
    $managedDefines += ',RA3_LAN_AUTO'
    $nativeDefines += ' /DRA3_LAN_AUTO'
}
if ($LanAuto) {
    $managedDefines += ',RA3_LAN_AUTO_TRIAL'
    $nativeDefines += ' /DRA3_LAN_AUTO_TRIAL'
}
if ($V03) { $managedDefines += ',RA3_V03_RELEASE' }
$sources = $names |
    ForEach-Object { Join-Path $PSScriptRoot "src/$_.cs" }
& $csc /nologo /platform:x86 /optimize /unsafe /target:library $managedDefines /r:System.Core.dll `
    "/out:$output\CnCFpsUnlocker.dll" @sources
if ($LASTEXITCODE -ne 0) { throw "Managed compiler exited with $LASTEXITCODE." }

$native = Join-Path $PSScriptRoot 'dll'
$command = 'call "{0}" >nul && cl.exe /nologo /W4 /WX /LD /MT /O2 /DPROXY_D3D9 {3} "{1}\proxy.c" "{1}\release_pe.c" /link /OUT:"{2}\d3d9.dll" /IMPLIB:"{2}\d3d9.lib" kernel32.lib' -f `
    $VcVars32, $native, $output, $nativeDefines
if ($BuildNativeCheck) {
    $command += ' && cl.exe /nologo /W4 /WX /MT /O2 {3} "{0}\tools\release_pe_check.c" "{1}\release_pe.c" /Fe:"{2}\release_pe_check.exe" kernel32.lib' -f `
        $PSScriptRoot, $native, $output, $nativeDefines
    $command += ' && dumpbin.exe /nologo /exports d3d9.dll'
}
Push-Location -LiteralPath $output
try {
    & $env:ComSpec /d /c $command
    if ($LASTEXITCODE -ne 0) { throw "Native compiler exited with $LASTEXITCODE." }
} finally {
    Pop-Location
}
