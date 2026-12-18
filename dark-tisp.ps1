<#
.SYNOPSIS
    DARK-TISP launcher - one command to deploy, integrate, bootstrap and validate TISP.

.DESCRIPTION
    Creates/updates the DARK-TISP Python environment next to this script and runs
    the toolkit. With no arguments it performs the complete setup ("up").

.EXAMPLE
    .\dark-tisp.ps1                       # full setup (core stack)
.EXAMPLE
    .\dark-tisp.ps1 up --with opencti,yeti # full setup + optional OpenCTI and Yeti
.EXAMPLE
    .\dark-tisp.ps1 status | test | creds | logs misp | down
#>
# No param() block on purpose: every argument is passed through to the Python CLI
# untouched (a ValueFromRemainingArguments parameter breaks on "--" in PowerShell 5.1).
$CliArgs = @($args)

$ErrorActionPreference = 'Stop'
$Root  = Split-Path -Parent $MyInvocation.MyCommand.Path
$Tool  = Join-Path $Root 'DARK-TISP'
$Venv  = Join-Path $Tool '.venv'
$Py    = Join-Path $Venv 'Scripts\python.exe'
$Req   = Join-Path $Tool 'requirements.txt'
$Stamp = Join-Path $Venv '.requirements.sha256'

# Keep pip's download cache next to the tool (not on the system drive).
$env:PIP_CACHE_DIR = Join-Path $Tool '.cache\pip'
$env:PIP_DISABLE_PIP_VERSION_CHECK = '1'

function Find-Python {
    $candidates = @(
        [pscustomobject]@{ Name = 'py';      Args = @('-3') },
        [pscustomobject]@{ Name = 'python';  Args = @() },
        [pscustomobject]@{ Name = 'python3'; Args = @() }
    )
    foreach ($c in $candidates) {
        $cmd = Get-Command $c.Name -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        $pyArgs = $c.Args
        try {
            # No double quotes in the probe: Windows PowerShell 5.1 strips them from native arguments.
            $num = & $cmd.Source @pyArgs -c 'import sys; print(sys.version_info[0] * 100 + sys.version_info[1])' 2>$null
            if ($LASTEXITCODE -eq 0 -and [int]$num -ge 309) {
                return [pscustomobject]@{ Exe = $cmd.Source; Args = $pyArgs }
            }
        } catch { }
    }
    return $null
}

if (-not (Test-Path $Py)) {
    $base = Find-Python
    if (-not $base) {
        Write-Host 'DARK-TISP needs Python 3.9 or newer: https://www.python.org/downloads/' -ForegroundColor Red
        exit 1
    }
    Write-Host "[DARK-TISP] creating Python environment in $Venv" -ForegroundColor Cyan
    $baseArgs = $base.Args
    & $base.Exe @baseArgs -m venv $Venv
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$hash = (Get-FileHash -Algorithm SHA256 -Path $Req).Hash
$current = if (Test-Path $Stamp) { (Get-Content $Stamp -Raw).Trim() } else { '' }
if ($current -ne $hash) {
    Write-Host '[DARK-TISP] installing Python dependencies' -ForegroundColor Cyan
    & $Py -m pip install --quiet --upgrade pip
    & $Py -m pip install --quiet -r $Req
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Set-Content -Path $Stamp -Value $hash -Encoding ascii
}

$env:PYTHONPATH = $Tool
$env:PYTHONIOENCODING = 'utf-8'
if (-not $CliArgs -or $CliArgs.Count -eq 0) { $CliArgs = @('up') }
& $Py -m darktisp @CliArgs
exit $LASTEXITCODE
