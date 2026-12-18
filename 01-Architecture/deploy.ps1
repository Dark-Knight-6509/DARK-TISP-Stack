#Requires -Version 5.1
<#
.SYNOPSIS
    TISP deployment (Windows) - thin wrapper around DARK-TISP.

.DESCRIPTION
    Kept for backwards compatibility with earlier documentation. All deployment
    logic (pre-flight checks, secret generation, local CA + RSA-4096 certificate,
    MariaDB AES-256 key file, config rendering, docker compose, health waits,
    service bootstrap and self-tests) lives in DARK-TISP. OpenSSL is no longer
    required on the host.

.PARAMETER Domain
    Platform FQDN (default: value in .env, else tisp.local).

.PARAMETER With
    Optional profiles: opencti, yeti (comma separated).

.EXAMPLE
    .\deploy.ps1
.EXAMPLE
    .\deploy.ps1 -Domain tisp.corp.example -With opencti
#>
[CmdletBinding()]
param(
    [string] $Domain,
    [string] $With
)

$launcher = Join-Path (Split-Path -Parent $PSScriptRoot) 'dark-tisp.ps1'
$cli = @('up')
if ($Domain) { $cli += @('--domain', $Domain) }
if ($With)   { $cli += @('--with', $With) }
& $launcher @cli
exit $LASTEXITCODE
