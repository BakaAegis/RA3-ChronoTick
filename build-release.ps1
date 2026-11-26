[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'dist/v0.1/bin'),
    [string]$VcVars32,
    [switch]$BuildNativeCheck
)

$ErrorActionPreference = 'Stop'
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
$sources = 'Unlocker', 'GridQueryFast', 'ParticleProbe', 'ParticleScanFast', 'ReleaseGrid' |
    ForEach-Object { Join-Path $PSScriptRoot "src/$_.cs" }
& $csc /nologo /platform:x86 /optimize /unsafe /target:library /define:RA3_V01_RELEASE /r:System.Core.dll `
    "/out:$output\CnCFpsUnlocker.dll" @sources
if ($LASTEXITCODE -ne 0) { throw "Managed compiler exited with $LASTEXITCODE." }

$native = Join-Path $PSScriptRoot 'dll'
$command = 'call "{0}" >nul && cl.exe /nologo /W4 /WX /LD /MT /O2 /DPROXY_D3D9 /DRA3_V01_RELEASE "{1}\proxy.c" "{1}\release_pe.c" /link /OUT:"{2}\d3d9.dll" /IMPLIB:"{2}\d3d9.lib" kernel32.lib' -f `
    $VcVars32, $native, $output
if ($BuildNativeCheck) {
    $command += ' && cl.exe /nologo /W4 /WX /MT /O2 "{0}\tools\release_pe_check.c" "{1}\release_pe.c" /Fe:"{2}\release_pe_check.exe" kernel32.lib' -f `
        $PSScriptRoot, $native, $output
    $command += ' && dumpbin.exe /nologo /exports d3d9.dll'
}
Push-Location -LiteralPath $output
try {
    & $env:ComSpec /d /c $command
    if ($LASTEXITCODE -ne 0) { throw "Native compiler exited with $LASTEXITCODE." }
} finally {
    Pop-Location
}
