#requires -Version 5.1
<#
.SYNOPSIS
    TPM-backed SSH credential vault (Windows, TPM 2.0 + CNG + TBS NV).

.DESCRIPTION
    The SSH private key is encrypted with a non-exportable RSA key that is
    generated and kept inside the TPM (Windows Platform Crypto Provider).
    The ciphertext is written to a TPM 2.0 NV index (owner-hierarchy NV
    storage) so the credential does not live on disk in usable form.

    Commands:
      setup    (Administrator, one time)  create TPM key, define/write NV index
      login    (normal user)              read NV, decrypt, run ssh, clean up
      status   show vault state
      uninstall (Administrator)           delete NV index, TPM key and files

    setup examples:
      .\TpmVault.ps1 setup -KeySource C:\path\to\id_ed25519 -SshUser alice -SshHost 203.0.113.10 -SshAlias myserver
      .\TpmVault.ps1 setup -KeySource C:\path\to\id_ed25519 -Force
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('setup', 'login', 'status', 'nv', 'verify', 'uninstall')]
    [string]$Command = 'login',

    # setup / uninstall options
    [string]$KeySource = '',
    [string]$SshUser = 'user',
    [string]$SshHost = 'example.com',
    [string]$SshAlias = 'myserver',
    [int]$SshPort = 22,
    [switch]$Force,

    # remaining args are passed to ssh on login
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Rest
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$ScriptDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$ConfigPath  = Join-Path $ScriptDir 'vault.json'
$BlobPath    = Join-Path $ScriptDir 'blob.bin'
$LogPath     = Join-Path $ScriptDir 'setup.log'
$TpmKeyName  = 'SSH-Vault'
$NvIndex     = [uint32]0x01500010
$NvDataSize  = 2048
$NvChunk     = 256
$ProviderName = 'Microsoft Platform Crypto Provider'

Add-Type -Path (Join-Path $ScriptDir 'TpmTbs.cs')

# --------------------------------------------------------------------------- helpers

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    try { Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8 } catch { }
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-CurrentSid {
    return [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}

function Set-RestrictedAcl {
    param([string]$Path, [switch]$Directory)
    $sid = Get-CurrentSid
    $perm = if ($Directory) { ':(OI)(CI)F' } else { ':F' }
    $icaclsArgs = @($Path, '/inheritance:r',
        '/grant:r', "*S-1-5-18$perm",
        '/grant:r', "*S-1-5-32-544$perm",
        '/grant:r', "*${sid}$perm")
    & icacls.exe @icaclsArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path" }
}

function Read-Config {
    if (-not (Test-Path -LiteralPath $ConfigPath)) { return $null }
    return (Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function Write-Config {
    param($Config)
    $json = $Config | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($ConfigPath, $json, (New-Object System.Text.UTF8Encoding($false)))
    Set-RestrictedAcl -Path $ConfigPath
}

function ConvertTo-Base64 {
    param([byte[]]$Bytes)
    return [Convert]::ToBase64String($Bytes)
}

function ConvertFrom-Base64 {
    param([string]$Text)
    return [Convert]::FromBase64String($Text)
}

function New-RandomBytes {
    param([int]$Count)
    $b = New-Object byte[] $Count
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    return $b
}

function Join-Bytes {
    param([byte[]]$A, [byte[]]$B)
    $r = New-Object byte[] ($A.Length + $B.Length)
    [Array]::Copy($A, 0, $r, 0, $A.Length)
    [Array]::Copy($B, 0, $r, $A.Length, $B.Length)
    return $r
}

function Get-Slice {
    param([byte[]]$Data, [int]$Offset, [int]$Count)
    $r = New-Object byte[] $Count
    [Array]::Copy($Data, $Offset, $r, 0, $Count)
    return $r
}

function Protect-Payload {
    param([byte[]]$Plain, [System.Security.Cryptography.CngKey]$TpmKey)
    $aesKey = New-RandomBytes 32
    $macKey = New-RandomBytes 32
    $iv = New-RandomBytes 16

    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.KeySize = 256
        $aes.Key = $aesKey
        $aes.IV = $iv
        $enc = $aes.CreateEncryptor()
        try { $ct = $enc.TransformFinalBlock($Plain, 0, $Plain.Length) } finally { $enc.Dispose() }
    } finally { $aes.Dispose() }

    $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (,$macKey)
    try { $mac = $hmac.ComputeHash((Join-Bytes $iv $ct)) } finally { $hmac.Dispose() }

    $rsa = New-Object System.Security.Cryptography.RSACng($TpmKey)
    try {
        $keyBlob = $rsa.Encrypt((Join-Bytes $aesKey $macKey),
            [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
        $rsaBytes = [int]($rsa.KeySize / 8)
    } finally { $rsa.Dispose() }

    $out = Join-Bytes (Join-Bytes $keyBlob $iv) $ct
    $out = Join-Bytes $out $mac
    return [pscustomobject]@{ Payload = $out; RsaCipherBytes = $rsaBytes }
}

function Unprotect-Payload {
    param([byte[]]$Payload, [System.Security.Cryptography.CngKey]$TpmKey, [int]$RsaCipherBytes)
    if ($Payload.Length -lt ($RsaCipherBytes + 16 + 16 + 32)) { throw 'payload is too short' }
    $keyBlob = Get-Slice $Payload 0 $RsaCipherBytes
    $iv = Get-Slice $Payload $RsaCipherBytes 16
    $mac = Get-Slice $Payload ($Payload.Length - 32) 32
    $ctLen = $Payload.Length - $RsaCipherBytes - 16 - 32
    $ct = Get-Slice $Payload ($RsaCipherBytes + 16) $ctLen

    $rsa = New-Object System.Security.Cryptography.RSACng($TpmKey)
    try {
        $keys = $rsa.Decrypt($keyBlob, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
    } finally { $rsa.Dispose() }
    if ($keys.Length -ne 64) { throw 'unexpected key material size' }
    $aesKey = Get-Slice $keys 0 32
    $macKey = Get-Slice $keys 32 32

    $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (,$macKey)
    try { $calc = $hmac.ComputeHash((Join-Bytes $iv $ct)) } finally { $hmac.Dispose() }
    $diff = 0
    for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($calc[$i] -bxor $mac[$i]) }
    if ($diff -ne 0) { throw 'payload authentication failed (tampered ciphertext)' }

    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.KeySize = 256
        $aes.Key = $aesKey
        $aes.IV = $iv
        $dec = $aes.CreateDecryptor()
        try { $plain = $dec.TransformFinalBlock($ct, 0, $ct.Length) } finally { $dec.Dispose() }
    } finally { $aes.Dispose() }
    return $plain
}

function Get-TpmProvider {
    return (New-Object System.Security.Cryptography.CngProvider($ProviderName))
}

function Open-TpmVaultKey {
    param([string]$Name)
    try {
        return [System.Security.Cryptography.CngKey]::Open($Name, (Get-TpmProvider))
    } catch {
        return $null
    }
}

function New-TpmVaultKey {
    param([string]$Name)
    $p = New-Object System.Security.Cryptography.CngKeyCreationParameters
    $p.Provider = Get-TpmProvider
    $p.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::None
    $p.KeyCreationOptions = [System.Security.Cryptography.CngKeyCreationOptions]::None
    $p.KeyUsage = [System.Security.Cryptography.CngKeyUsages]::AllUsages
    return [System.Security.Cryptography.CngKey]::Create(
        [System.Security.Cryptography.CngAlgorithm]::Rsa, $Name, $p)
}

function Get-OwnerAuth {
    param([IntPtr]$TbsContext)
    # Windows 10/11 normally leaves the owner auth empty. Try the TBS API first.
    foreach ($type in @(1, 13)) {
        $res = 0
        $auth = [TpmTbs]::TryGetOwnerAuth($TbsContext, [uint32]$type, [ref]$res)
        if ($null -ne $auth) { return $auth }
    }
    return (New-Object byte[] 0)
}

function Invoke-TpmCommand {
    param([IntPtr]$TbsContext, [byte[]]$Command, [string]$What)
    $res = 0
    $resp = [TpmTbs]::Submit($TbsContext, $Command, [ref]$res)
    if ($null -eq $resp) {
        throw ("$What : TBS submit failed (tbs=0x{0:X8})" -f $res)
    }
    $rc = [TpmTbs]::ResponseCode($resp)
    if ($rc -ne 0) {
        throw ("$What : TPM error $([TpmTbs]::RcText($rc))")
    }
    return $resp
}

function Write-NvPayload {
    param([IntPtr]$TbsContext, [byte[]]$IndexAuth, [byte[]]$Data)
    $offset = 0
    while ($offset -lt $Data.Length) {
        $n = [Math]::Min($NvChunk, $Data.Length - $offset)
        $chunk = Get-Slice $Data $offset $n
        Invoke-TpmCommand -TbsContext $TbsContext -What ("NV_Write @{0}" -f $offset) `
            -Command ([TpmTbs]::BuildNvWrite($NvIndex, $IndexAuth, $chunk, $offset)) | Out-Null
        $offset += $n
    }
}

function Read-NvPayload {
    param($Config)
    $tbs = 0
    $h = [TpmTbs]::OpenContext([ref]$tbs)
    if ($h -eq [IntPtr]::Zero) { throw ("TBS context failed (0x{0:X8})" -f $tbs) }
    try {
        $auth = ConvertFrom-Base64 $Config.nvAuth
        $total = [int]$Config.payloadLength
        $out = New-Object byte[] $total
        $offset = 0
        while ($offset -lt $total) {
            $n = [Math]::Min($NvChunk, $total - $offset)
            $resp = Invoke-TpmCommand -TbsContext $h -What ("NV_Read @{0}" -f $offset) `
                -Command ([TpmTbs]::BuildNvRead([uint32]$Config.nvIndex, $auth, $n, $offset))
            $chunk = [TpmTbs]::ParseNvReadData($resp)
            if ($null -eq $chunk) { throw ("TPM NV read returned malformed data at offset $offset") }
            if ($chunk.Length -ne $n) { throw ("TPM NV read returned $($chunk.Length) bytes, expected $n") }
            [Array]::Copy($chunk, 0, $out, $offset, $n)
            $offset += $n
        }
        return $out
    } finally {
        [TpmTbs]::CloseContext($h)
    }
}

# --------------------------------------------------------------------------- setup

function Invoke-Setup {
    if (-not (Test-IsAdmin)) { throw 'setup must run as Administrator (TPM NV needs owner-hierarchy access)' }
    Write-Log "=== setup start (elevated) ==="

    # Resolve the source key before doing anything destructive
    if ([string]::IsNullOrWhiteSpace($KeySource)) {
        $auto = Join-Path (Split-Path $ScriptDir -Parent) 'id_ed25519'
        if (Test-Path -LiteralPath $auto) { $KeySource = $auto }
    }
    if ([string]::IsNullOrWhiteSpace($KeySource) -or -not (Test-Path -LiteralPath $KeySource)) {
        throw "SSH private key not found. Pass -KeySource <path>."
    }
    $KeySource = (Resolve-Path -LiteralPath $KeySource).Path
    $keyBytes = [System.IO.File]::ReadAllBytes($KeySource)
    if ($keyBytes.Length -eq 0) { throw 'source key is empty' }
    Write-Log "source key: $KeySource ($($keyBytes.Length) bytes)"

    Set-RestrictedAcl -Path $ScriptDir -Directory

    # 1) TPM-resident (non-exportable) RSA wrapping key
    $key = Open-TpmVaultKey -Name $TpmKeyName
    if ($null -ne $key -and $Force) {
        $key.Delete(); $key = $null
        Write-Log 'deleted previous TPM vault key (-Force)'
    }
    if ($null -eq $key) {
        $key = New-TpmVaultKey -Name $TpmKeyName
        Write-Log "created TPM vault key '$TpmKeyName' (non-exportable, TPM-resident)"
    } else {
        Write-Log "reusing TPM vault key '$TpmKeyName'"
    }

    try {
        $protected = Protect-Payload -Plain $keyBytes -TpmKey $key
    } finally {
        $key.Dispose()
    }
    $cipher = $protected.Payload
    $rsaBytes = [int]$protected.RsaCipherBytes
    $payloadLength = $cipher.Length
    Write-Log "encrypted key payload: $payloadLength bytes (AES-256-CBC+HMAC-SHA256, AES key wrapped by TPM RSA-OAEP-SHA256)"

    # 2) TPM NV index
    $nvAuth = New-RandomBytes 16
    $nvOk = $false
    $nvError = ''
    $tbs = 0
    $h = [TpmTbs]::OpenContext([ref]$tbs)
    if ($h -eq [IntPtr]::Zero) {
        $nvError = ("TBS context failed (0x{0:X8})" -f $tbs)
    } else {
        try {
            $ownerAuth = Get-OwnerAuth -TbsContext $h
            Write-Log "owner auth: $($ownerAuth.Length) bytes"

            # remove an existing index of ours, if it is there
            $rp = [TpmTbs]::Submit($h, [TpmTbs]::BuildNvReadPublic($NvIndex), [ref]$tbs)
            if ($null -ne $rp -and [TpmTbs]::ResponseCode($rp) -eq 0) {
                Write-Log ("NV index 0x{0:X8} already exists, undefining it" -f $NvIndex)
                $resp = [TpmTbs]::Submit($h,
                    [TpmTbs]::BuildNvUndefineSpace($ownerAuth, $NvIndex), [ref]$tbs)
                if ($null -eq $resp -or [TpmTbs]::ResponseCode($resp) -ne 0) {
                    $rc = if ($resp) { [TpmTbs]::ResponseCode($resp) } else { 0xFFFFFFFF }
                    throw ("NV_UndefineSpace failed: {0}" -f [TpmTbs]::RcText([uint32]$rc))
                }
            }

            $attrs = [uint32]([TpmTbs]::NV_ATTR_AUTHWRITE -bor [TpmTbs]::NV_ATTR_AUTHREAD -bor [TpmTbs]::NV_ATTR_NO_DA)
            $resp = [TpmTbs]::Submit($h,
                [TpmTbs]::BuildNvDefineSpace($ownerAuth, $NvIndex, $nvAuth, $attrs, $NvDataSize),
                [ref]$tbs)
            if ($null -eq $resp) { throw ("TBS NV_DefineSpace failed (0x{0:X8})" -f $tbs) }
            $rc = [TpmTbs]::ResponseCode($resp)
            if ($rc -ne 0) { throw ("NV_DefineSpace failed: {0}" -f [TpmTbs]::RcText($rc)) }
            Write-Log ("defined NV index 0x{0:X8} ({1} bytes)" -f $NvIndex, $NvDataSize)

            Write-NvPayload -TbsContext $h -IndexAuth $nvAuth -Data $cipher

            # verify by reading it back through the index auth
            $verifyConfig = [pscustomobject]@{
                nvIndex = [int64]$NvIndex
                nvAuth = (ConvertTo-Base64 $nvAuth)
                payloadLength = $payloadLength
            }
            $readBack = Read-NvPayload -Config $verifyConfig
            if ([Convert]::ToBase64String($readBack) -ne [Convert]::ToBase64String($cipher)) {
                throw 'NV read-back verification mismatch'
            }
            $nvOk = $true
            Write-Log 'NV write verified'
        } catch {
            $nvError = $_.Exception.Message
            Write-Log "NV path failed: $nvError" 'WARN'
        } finally {
            [TpmTbs]::CloseContext($h)
        }
    }

    # 3) Persist config + fallback blob
    if ($nvOk) {
        Remove-Item -LiteralPath $BlobPath -Force -ErrorAction SilentlyContinue
        $storage = 'tpm-nv'
    } else {
        [System.IO.File]::WriteAllBytes($BlobPath, $cipher)
        Set-RestrictedAcl -Path $BlobPath
        $storage = 'tpm-file'
        Write-Log "NV unavailable, stored TPM-encrypted blob in $BlobPath" 'WARN'
    }

    $config = [ordered]@{
        version      = 1
        storage      = $storage
        tpmKeyName   = $TpmKeyName
        nvIndex      = [int64]$NvIndex
        nvDataSize   = $NvDataSize
        nvAuth       = (ConvertTo-Base64 $nvAuth)
        payloadLength = $payloadLength
        rsaCipherBytes = $rsaBytes
        cipher       = 'AES-256-CBC+HMAC-SHA256 / RSA-OAEP-SHA256'
        sshUser      = $SshUser
        sshHost      = $SshHost
        sshPort      = $SshPort
        sshAlias     = $SshAlias
        createdUtc   = (Get-Date).ToUniversalTime().ToString('o')
        sourceSha256 = (Get-FileHash -LiteralPath $KeySource -Algorithm SHA256).Hash
    }
    Write-Config ([pscustomobject]$config)
    Write-Log "storage mode: $storage"

    # 4) ~/.ssh config + known_hosts (non-destructive append)
    Initialize-SshClientConfig

    # 5) Put the vault directory on the user PATH so `ssh-vault` works anywhere
    Ensure-UserPath -Path $ScriptDir

    Write-Log "=== setup done ==="
    Write-Log "Run: ssh-vault      (one-click login as $SshUser@$SshHost)"
}

function Initialize-SshClientConfig {
    $sshDir = Join-Path $env:USERPROFILE '.ssh'
    if (-not (Test-Path -LiteralPath $sshDir)) {
        New-Item -ItemType Directory -Path $sshDir -Force | Out-Null
    }
    $cfgPath = Join-Path $sshDir 'config'
    $marker = '# >>> TPM-SSH-Vault'
    $endMarker = '# <<< TPM-SSH-Vault'
    $agentPub = (Join-Path $env:LOCALAPPDATA 'TPM-SSH-Agent\tpm-agent.pub') -replace '\\', '/'
    $block = @"
$marker
Host $SshAlias $SshAlias.site
    HostName $SshHost
    User $SshUser
    Port $SshPort
    IdentityAgent //./pipe/tpm-ssh-agent
    IdentitiesOnly yes
    IdentityFile $agentPub
$endMarker
"@
    $content = if (Test-Path -LiteralPath $cfgPath) { Get-Content -LiteralPath $cfgPath -Raw -ErrorAction SilentlyContinue } else { '' }
    if ($null -eq $content) { $content = '' }
    if ($content -match [regex]::Escape($marker)) {
        $pattern = "(?s)$([regex]::Escape($marker)).*?$([regex]::Escape($endMarker))"
        $content = [regex]::Replace($content, $pattern, $block)
    } else {
        if ($content.Length -gt 0 -and -not $content.EndsWith("`n")) { $content += "`n" }
        $content += $block + "`n"
    }
    [System.IO.File]::WriteAllText($cfgPath, $content, (New-Object System.Text.UTF8Encoding($false)))
}

function Ensure-UserPath {
    param([string]$PathToAdd)
    $current = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ($null -eq $current) { $current = '' }
    $parts = $current -split ';' | Where-Object { $_ -ne '' }
    $found = $false
    foreach ($p in $parts) {
        if ($p.TrimEnd('\') -ieq $PathToAdd.TrimEnd('\')) { $found = $true; break }
    }
    if (-not $found) {
        $new = if ($current.Trim() -eq '') { $PathToAdd } else { $current.TrimEnd(';') + ';' + $PathToAdd }
        [Environment]::SetEnvironmentVariable('Path', $new, 'User')
    }
    # also make it available in this shell
    if (($env:Path -split ';') -notcontains $PathToAdd) {
        $env:Path = $env:Path.TrimEnd(';') + ';' + $PathToAdd
    }
}

# --------------------------------------------------------------------------- login

function Invoke-Login {
    $config = Read-Config
    if ($null -eq $config) { throw "Vault is not configured. Run '$PSCommandPath setup -KeySource <path>' as Administrator first." }

    # 1) ciphertext, from TPM NV or the TPM-encrypted fallback file
    if ($config.storage -eq 'tpm-nv') {
        $cipher = Read-NvPayload -Config $config
    } elseif ($config.storage -eq 'tpm-file') {
        if (-not (Test-Path -LiteralPath $BlobPath)) { throw "Fallback blob missing: $BlobPath" }
        $cipher = [System.IO.File]::ReadAllBytes($BlobPath)
    } else {
        throw "Unknown storage mode: $($config.storage)"
    }

    # 2) decrypt with the TPM-resident key
    $key = Open-TpmVaultKey -Name $config.tpmKeyName
    if ($null -eq $key) {
        throw 'TPM vault key not found. TPM cleared, or the key was created under a different Windows user.'
    }
    try {
        $keyBytes = Unprotect-Payload -Payload $cipher -TpmKey $key -RsaCipherBytes ([int]$config.rsaCipherBytes)
    } finally {
        $key.Dispose()
    }

    # 3) materialize in a private temp file, run ssh, then remove it
    $runtimeDir = Join-Path $ScriptDir '.runtime'
    if (-not (Test-Path -LiteralPath $runtimeDir)) {
        New-Item -ItemType Directory -Path $runtimeDir -Force | Out-Null
    }
    Set-RestrictedAcl -Path $runtimeDir -Directory
    $tmpKey = Join-Path $runtimeDir ('key_' + [Guid]::NewGuid().ToString('N') + '.pem')
    [System.IO.File]::WriteAllBytes($tmpKey, $keyBytes)
    Set-RestrictedAcl -Path $tmpKey

    $target = if ($config.sshAlias) { $config.sshAlias } else { "$($config.sshUser)@$($config.sshHost)" }
    $sshArgs = @('-i', $tmpKey, '-o', 'IdentityAgent=none', '-o', 'IdentitiesOnly=yes', '-o', 'PreferredAuthentications=publickey')
    if ($null -ne $Rest -and $Rest.Count -gt 0) {
        # `ssh-vault <command...>`  -> ssh <alias> <command...>
        $sshArgs += $target
        $sshArgs += $Rest
    } else {
        $sshArgs += $target
    }

    try {
        & ssh.exe @sshArgs
        $code = $LASTEXITCODE
    } finally {
        try {
            [System.IO.File]::WriteAllBytes($tmpKey, (New-RandomBytes $keyBytes.Length))
        } catch { }
        Remove-Item -LiteralPath $tmpKey -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $runtimeDir -Force -Recurse -ErrorAction SilentlyContinue
        # scrub our in-memory copies as best we can
        if ($keyBytes) { [Array]::Clear($keyBytes, 0, $keyBytes.Length) }
        if ($cipher) { [Array]::Clear($cipher, 0, $cipher.Length) }
    }
    exit $code
}

# --------------------------------------------------------------------------- status

function Show-Status {
    $config = Read-Config
    if ($null -eq $config) {
        Write-Host 'Vault: NOT CONFIGURED'
        return
    }
    Write-Host "Vault dir    : $ScriptDir"
    Write-Host "Storage      : $($config.storage)"
    Write-Host "TPM key      : $($config.tpmKeyName)"
    Write-Host "SSH target   : $($config.sshUser)@$($config.sshHost):$($config.sshPort) (alias: $($config.sshAlias))"
    $key = Open-TpmVaultKey -Name $config.tpmKeyName
    if ($null -eq $key) {
        Write-Host 'TPM key      : MISSING'
    } else {
        Write-Host "TPM key      : present, export policy = $($key.ExportPolicy)"
        $key.Dispose()
    }
    if ($config.storage -eq 'tpm-nv') {
        try {
            $ct = Read-NvPayload -Config $config
            Write-Host "NV ciphertext: readable ($($ct.Length) bytes)"
        } catch {
            Write-Host "NV ciphertext: ERROR - $($_.Exception.Message)"
        }
    } elseif ($config.storage -eq 'tpm-file') {
        Write-Host "Blob file    : $(if (Test-Path -LiteralPath $BlobPath) { 'present' } else { 'MISSING' })"
    }
    Write-Host "Created (UTC): $($config.createdUtc)"
}

# --------------------------------------------------------------------------- nv

function Show-Nv {
    $config = Read-Config
    if ($null -eq $config) {
        Write-Host 'Vault: NOT CONFIGURED'
        return
    }
    if ($config.storage -ne 'tpm-nv') {
        Write-Host "Storage mode: $($config.storage) (payload is not stored in a TPM NV index)"
        return
    }

    $tbs = 0
    $h = [TpmTbs]::OpenContext([ref]$tbs)
    if ($h -eq [IntPtr]::Zero) {
        Write-Host ("TBS context failed (0x{0:X8})" -f $tbs)
        return
    }
    try {
        $nvIndex = [uint32]$config.nvIndex
        $resp = [TpmTbs]::Submit($h, [TpmTbs]::BuildNvReadPublic($nvIndex), [ref]$tbs)
        if ($null -eq $resp) { throw ("TBS NV_ReadPublic failed (0x{0:X8})" -f $tbs) }
        $rc = [TpmTbs]::ResponseCode($resp)
        if ($rc -ne 0) {
            Write-Host ("NV_ReadPublic failed: {0}" -f [TpmTbs]::RcText($rc))
            return
        }

        Write-Host 'NV index public:'
        Write-Host ("  " + [TpmTbs]::DescribeNvPublic($resp))

        $data = Read-NvPayload -Config $config
        Write-Host ("NV payload     : {0} bytes (encrypted; not the SSH private key in plaintext)" -f $data.Length)
        Write-Host 'NV payload hex :'
        for ($i = 0; $i -lt $data.Length; $i += 32) {
            $n = [Math]::Min(32, $data.Length - $i)
            $chunk = Get-Slice $data $i $n
            Write-Host ("  {0:X4}: {1}" -f $i, ([BitConverter]::ToString($chunk) -replace '-', ' '))
        }
        Write-Host 'NV payload b64 :'
        Write-Host ("  " + [Convert]::ToBase64String($data))
    } finally {
        [TpmTbs]::CloseContext($h)
    }
}

# --------------------------------------------------------------------------- verify

function Invoke-Verify {
    $config = Read-Config
    if ($null -eq $config) { throw 'Vault is not configured.' }

    if ($config.storage -eq 'tpm-nv') {
        $cipher = Read-NvPayload -Config $config
    } elseif ($config.storage -eq 'tpm-file') {
        if (-not (Test-Path -LiteralPath $BlobPath)) { throw "Fallback blob missing: $BlobPath" }
        $cipher = [System.IO.File]::ReadAllBytes($BlobPath)
    } else {
        throw "Unknown storage mode: $($config.storage)"
    }

    $key = Open-TpmVaultKey -Name $config.tpmKeyName
    if ($null -eq $key) { throw 'TPM vault key not found.' }
    try {
        $plain = Unprotect-Payload -Payload $cipher -TpmKey $key -RsaCipherBytes ([int]$config.rsaCipherBytes)
    } finally {
        $key.Dispose()
    }

    try {
        $shaAlg = [System.Security.Cryptography.SHA256]::Create()
        try { $sha = $shaAlg.ComputeHash($plain) } finally { $shaAlg.Dispose() }
        $hex = ([BitConverter]::ToString($sha) -replace '-', '')
        Write-Host 'TPM decryption : OK (only possible on this machine with this TPM)'
        Write-Host "plaintext size : $($plain.Length) bytes"
        Write-Host "SHA256         : $hex"
        Write-Host "config hash    : $($config.sourceSha256)"
        if ($hex -ieq [string]$config.sourceSha256) {
            Write-Host 'Result         : MATCH (decrypted data is exactly the original SSH private key)'
        } else {
            Write-Host 'Result         : MISMATCH'
            exit 1
        }
        Write-Host 'Note           : private key bytes are intentionally not printed.'
    } finally {
        if ($plain) { [Array]::Clear($plain, 0, $plain.Length) }
        if ($cipher) { [Array]::Clear($cipher, 0, $cipher.Length) }
    }
}

# --------------------------------------------------------------------------- uninstall

function Invoke-Uninstall {
    if (-not (Test-IsAdmin)) { throw 'uninstall must run as Administrator' }
    $config = Read-Config
    if ($null -ne $config) {
        $tbs = 0
        $h = [TpmTbs]::OpenContext([ref]$tbs)
        if ($h -ne [IntPtr]::Zero) {
            try {
                $ownerAuth = Get-OwnerAuth -TbsContext $h
                $resp = [TpmTbs]::Submit($h,
                    [TpmTbs]::BuildNvUndefineSpace($ownerAuth, [uint32]$config.nvIndex), [ref]$tbs)
                if ($resp -and [TpmTbs]::ResponseCode($resp) -eq 0) {
                    Write-Host ("Removed NV index 0x{0:X8}" -f [uint32]$config.nvIndex)
                } else {
                    Write-Host 'NV index removal skipped/failed (may not exist)'
                }
            } finally {
                [TpmTbs]::CloseContext($h)
            }
        }
        $key = Open-TpmVaultKey -Name $config.tpmKeyName
        if ($null -ne $key) { $key.Delete(); Write-Host "Removed TPM key $($config.tpmKeyName)" }
    }
    foreach ($f in @($ConfigPath, $BlobPath, $LogPath)) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    }
    $runtime = Join-Path $ScriptDir '.runtime'
    if (Test-Path -LiteralPath $runtime) { Remove-Item -LiteralPath $runtime -Force -Recurse }
    Write-Host 'Vault data removed. The scripts and (if added) the PATH entry were left in place.'
}

# --------------------------------------------------------------------------- dispatch

switch ($Command) {
    'setup' {
        if (-not (Test-IsAdmin)) {
            # Resolve key source before elevation because cwd/relative paths change.
            $src = $KeySource
            if ([string]::IsNullOrWhiteSpace($src)) {
                $candidate = Join-Path (Split-Path $ScriptDir -Parent) 'id_ed25519'
                if (Test-Path -LiteralPath $candidate) { $src = $candidate }
            }
            if ([string]::IsNullOrWhiteSpace($src) -or -not (Test-Path -LiteralPath $src)) {
                Write-Host 'ERROR: source SSH key not found. Usage: TpmVault.ps1 setup -KeySource <path>' -ForegroundColor Red
                exit 2
            }
            $src = (Resolve-Path -LiteralPath $src).Path
            $argLine = '-NoProfile -ExecutionPolicy Bypass -File "{0}" setup -KeySource "{1}" -SshUser "{2}" -SshHost "{3}" -SshAlias "{4}" -SshPort {5}' -f `
                $PSCommandPath, $src, $SshUser, $SshHost, $SshAlias, $SshPort
            if ($Force) { $argLine += ' -Force' }
            Write-Host 'Requesting Administrator elevation (one UAC prompt)...'
            $p = Start-Process -FilePath powershell.exe -Verb RunAs -ArgumentList $argLine -PassThru
            $p.WaitForExit()
            # show the elevated log
            $log = $LogPath
            if (Test-Path -LiteralPath $log) {
                Get-Content -LiteralPath $log -Tail 60 | ForEach-Object { Write-Host $_ }
            }
            exit $p.ExitCode
        }
        try {
            Invoke-Setup
        } catch {
            Write-Log ("FATAL: " + $_.Exception.ToString()) 'ERROR'
            Write-Log ("STACK: " + $_.ScriptStackTrace) 'ERROR'
            exit 1
        }
        break
    }
    'login' { Invoke-Login; break }
    'status' { Show-Status; break }
    'nv' { Show-Nv; break }
    'verify' { Invoke-Verify; break }
    'uninstall' { Invoke-Uninstall; break }
}
