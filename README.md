# tpm-ssh-agent

A small Windows SSH agent whose ECDSA P-256 private key is generated and held by the TPM 2.0. The agent process never receives the private key material; it only holds a CNG key handle and asks the TPM to sign SSH authentication data.

This repository contains:

- `src/TpmSshAgent` — the TPM-backed SSH agent (C# / .NET Framework 4.8).
- `vault/` — an optional legacy TPM NV credential vault for existing Ed25519 keys (PowerShell + TBS).
- `scripts/` — build and helper scripts.

No private keys, tokens, hostnames, or user credentials are included in this repository.

## Why ECDSA P-256?

Windows CNG/BCrypt (including the TPM Platform Crypto Provider) supports ECDSA P-256/P-384 and RSA, but not Ed25519. An SSH agent that signs inside the TPM therefore uses ECDSA P-256. If you must keep an existing Ed25519 key, see the VBS Enclave notes at the bottom.

## Requirements

- Windows 10/11 x64 with TPM 2.0 and the Microsoft Platform Crypto Provider
- .NET Framework 4.8 (`csc.exe` is included with Windows)
- Win32-OpenSSH client (`ssh.exe`, `ssh-add.exe`)
- A TPM 2.0 that is enabled and ready (`Get-Tpm` or `tpmtool getdeviceinformation`)

No administrator rights are required to create or use the TPM key on the machines tested during development. Some environments may restrict TPM key creation through policy.

## Build

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
```

The output is `build\tpm-ssh-agent.exe`.

Optionally deploy it:

```powershell
$dir = Join-Path $env:LOCALAPPDATA 'TPM-SSH-Agent'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
Copy-Item build\tpm-ssh-agent.exe $dir
```

## Quick start

1. Create a non-exportable TPM key and print its public key:

   ```powershell
   & "$env:LOCALAPPDATA\TPM-SSH-Agent\tpm-ssh-agent.exe" create-key
   ```

   The command prints a line like:

   ```text
   ecdsa-sha2-nistp256 AAAA... tpm-ssh-agent@MACHINE
   ```

   Append that line to `~/.ssh/authorized_keys` on the server.

2. Start the agent:

   ```powershell
   & "$env:LOCALAPPDATA\TPM-SSH-Agent\tpm-ssh-agent.exe" serve
   ```

   For a hidden background instance:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\start-agent.ps1
   ```

3. Configure the OpenSSH client (`~/.ssh/config`):

   ```sshconfig
   Host myserver
       HostName 203.0.113.10
       User alice
       Port 22
       IdentityAgent //./pipe/tpm-ssh-agent
       IdentitiesOnly yes
       # The agent key is selected through its public key. Without this file,
       # IdentitiesOnly would hide agent identities.
       IdentityFile C:/Users/<you>/AppData/Local/TPM-SSH-Agent/tpm-agent.pub
   ```

   Save the public key to that path:

   ```powershell
   & "$env:LOCALAPPDATA\TPM-SSH-Agent\tpm-ssh-agent.exe" pubkey |
       Set-Content "$env:LOCALAPPDATA\TPM-SSH-Agent\tpm-agent.pub" -Encoding ASCII
   ```

4. Connect:

   ```powershell
   ssh myserver
   ```

Alternatively, set `SSH_AUTH_SOCK` to `\\.\pipe\tpm-ssh-agent` in the current shell instead of using `IdentityAgent`.

## Commands

| Command | Purpose |
| --- | --- |
| `create-key` | Create (or reuse) the non-exportable TPM ECDSA P-256 key and print the public key |
| `create-key --force` | Delete the existing TPM key and create a new one |
| `pubkey` | Print the public key in `authorized_keys` format |
| `serve` | Run the SSH agent on a named pipe |
| `status` | Check whether the agent is running and has one identity |
| `selftest` | Sign and verify a random test message with the TPM key |

Common options:

- `--key-name NAME` (default `TPM-SSH-Agent-Key`)
- `--pipe-name NAME` (default `tpm-ssh-agent`)
- `--comment TEXT` (default `tpm-ssh-agent@<MACHINE>`)
- `--verbose`

## How it works

- The key is created with `CngKey.Create(CngAlgorithm.ECDsaP256, ...)` using the provider `Microsoft Platform Crypto Provider`.
- Export policy is `None`: the private key cannot be exported from the TPM.
- The agent holds only a `CngKey` handle. It cannot read the private key bytes.
- `SSH_AGENTC_REQUEST_IDENTITIES` returns the public key blob.
- `SSH_AGENTC_SIGN_REQUEST` passes the SSH authentication data to `ECDsaCng.SignData`; the TPM performs the ECDSA signature. The agent converts the raw `r || s` signature to SSH `ecdsa-sha2-nistp256` signature format.
- The named pipe is created with an ACL for the current user, `SYSTEM`, and `Administrators`.
- The agent does not support adding, removing, or locking keys. It is a signing service, not an agent that can import keys.

## Security notes

What this improves:

- The private key never appears in the agent process, a temporary key file, or a memory dump of the agent.
- The key is non-exportable and tied to this TPM. Copying files to another machine does not move the key.
- The agent only returns signatures; it never reveals the private key.

Limitations:

- Any process running as the same Windows user can ask the agent to sign. This is the normal SSH agent trust model. There is no PIN or Windows Hello confirmation in this implementation.
- Side-channel resistance is delegated to the TPM's ECDSA implementation. The host-side code uses a fixed-time public-key comparison but is not a replacement for hardware side-channel evaluation.
- If the TPM is cleared or the motherboard/TPM is replaced, the key is lost. Add a second independent key to `authorized_keys` if you need a recovery path.
- Windows CNG does not currently support Ed25519. This agent uses ECDSA P-256.
- Do not enable SSH agent forwarding to untrusted hosts unless you understand the risk.

## Optional legacy vault

`vault/TpmVault.ps1` stores an existing SSH private key encrypted in TPM NV using a TPM-resident RSA key. It was the first version of this project and is kept as a fallback for Ed25519 keys. It requires a one-time elevated setup:

```powershell
.\vault\TpmVault.ps1 setup -KeySource C:\path\to\id_ed25519 `
    -SshUser alice -SshHost 203.0.113.10 -SshAlias myserver
```

The vault's login path decrypts the private key into user memory and a short-lived temporary file. For that reason, the TPM-resident agent in `src/TpmSshAgent` is the recommended path. The vault scripts in this repository are sanitized copies with placeholder defaults and no embedded host keys.

## VBS Enclave and Ed25519

If you must keep an Ed25519 key and want the key to stay out of the normal OS memory, a VBS Enclave-based signer is possible on Windows 11 24H2+ (build 26100.2314 or later) with VBS and test signing/production Trusted Signing. That is a separate project: it requires a signed enclave DLL (VBS Enclave EKU), a constant-time Ed25519 implementation inside the enclave, and integration with an SSH agent. It is not implemented here.

## License

MITNC-1.0 (MIT + NO CLAUDE License). See `LICENSE`.

The license is MIT-style with an exclusion for Anthropic, PBC and its affiliates;
see the license text for the exact terms. The license text is from
[the-shop/mitnc](https://github.com/the-shop/mitnc).
