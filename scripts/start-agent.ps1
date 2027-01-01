#requires -Version 5.1
<#
.SYNOPSIS
    Starts tpm-ssh-agent.exe in the background if it is not already running.
#>
param(
    [string]$AgentPath = (Join-Path $env:LOCALAPPDATA 'TPM-SSH-Agent\tpm-ssh-agent.exe'),
    [string]$PipeName = 'tpm-ssh-agent'
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $AgentPath)) {
    throw "TPM SSH agent not found: $AgentPath. Build it and copy it there first."
}

function Test-Running {
    & cmd.exe /c "`"$AgentPath`" status --pipe-name `"$PipeName`" >nul 2>&1"
    return ($LASTEXITCODE -eq 0)
}

if (Test-Running) {
    Write-Host 'TPM SSH agent is already running.'
    exit 0
}

Start-Process -FilePath $AgentPath `
    -ArgumentList @('serve', '--pipe-name', $PipeName) `
    -WindowStyle Hidden | Out-Null

for ($i = 0; $i -lt 50; $i++) {
    Start-Sleep -Milliseconds 200
    if (Test-Running) {
        Write-Host "TPM SSH agent started on \\\\.\\pipe\\$PipeName."
        exit 0
    }
}

throw 'TPM SSH agent failed to start. Run "tpm-ssh-agent.exe create-key" first.'
