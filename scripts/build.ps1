#requires -Version 5.1
<#
.SYNOPSIS
    Builds tpm-ssh-agent.exe with the .NET Framework C# compiler (no NuGet needed).
#>
param(
    [string]$OutputDir = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $root 'build'
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc)) {
    $csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
}
if (-not (Test-Path -LiteralPath $csc)) {
    throw 'C# compiler (csc.exe) not found. Install .NET Framework 4.8.'
}

$source = Join-Path $root 'src\TpmSshAgent\TpmSshAgent.cs'
$output = Join-Path $OutputDir 'tpm-ssh-agent.exe'

& $csc /nologo /target:exe /platform:x64 /optimize+ `
    /r:System.dll /r:System.Core.dll /r:System.Security.dll `
    "/out:$output" $source
if ($LASTEXITCODE -ne 0) {
    throw "Build failed with exit code $LASTEXITCODE"
}

Write-Host "Built: $output"
