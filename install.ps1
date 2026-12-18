#Requires -Version 5.1
<#
.SYNOPSIS
    One-command installer for TISP + DARK-TISP on Windows.

.DESCRIPTION
    Run once:
        powershell -ExecutionPolicy Bypass -File D:\CLAUDE\tisp-complete\install.ps1

    It will:
      1. check for winget and Python 3.9+ (installing Python to D:\Python312
         with winget if it is missing);
      2. create the DARK-TISP Python environment and install its packages;
      3. register a 'dark-tisp' command for your user account (PATH);
      4. check WSL 2 and Docker Desktop, installing Docker Desktop with winget
         if missing - program files AND image/volume storage on D: by default -
         then start it and wait until the engine answers;
      5. run the pre-flight checks;
      6. run the complete platform setup ('dark-tisp up'), unless -NoStart is given.

    Afterwards the whole tool is driven by one command from any terminal:
        dark-tisp

.PARAMETER With
    Optional components: opencti, yeti, opencti,yeti, all or none.

.PARAMETER Domain
    Platform host name (default tisp.local).

.PARAMETER DockerInstallDir
    Where Docker Desktop program files go (new installations only).
    Default: D:\DockerDesktop\app when a D: drive exists, else Docker's default.

.PARAMETER DockerDataRoot
    Where Docker stores images and volumes (new installations only).
    Default: D:\DockerDesktop\data when a D: drive exists, else Docker's default.

.PARAMETER NoStart
    Install and register only; do not deploy the platform.

.PARAMETER SkipPrerequisites
    Never install Python / Docker / WSL - only check them.

.PARAMETER Yes
    Answer yes to every prompt (unattended).

.PARAMETER Uninstall
    Remove the 'dark-tisp' command from PATH (platform data is untouched;
    use 'dark-tisp down --volumes' first to delete it).

.EXAMPLE
    .\install.ps1
.EXAMPLE
    .\install.ps1 -With opencti -Yes
.EXAMPLE
    .\install.ps1 -NoStart
#>
[CmdletBinding()]
param(
    [string] $With,
    [string] $Domain,
    [string] $DockerInstallDir,
    [string] $DockerDataRoot,
    [switch] $NoStart,
    [switch] $SkipPrerequisites,
    [switch] $Yes,
    [switch] $Uninstall
)

$ErrorActionPreference = 'Stop'

# Keep large installs off the system drive when a D: drive exists; otherwise use
# the installers' default locations.
$HasDDrive = Test-Path 'D:\'
if (-not $DockerInstallDir -and $HasDDrive) { $DockerInstallDir = 'D:\DockerDesktop\app' }
if (-not $DockerDataRoot   -and $HasDDrive) { $DockerDataRoot   = 'D:\DockerDesktop\data' }
$PythonTargetDir = if ($HasDDrive) { 'D:\Python312' } else { '' }

$Root     = Split-Path -Parent $MyInvocation.MyCommand.Path
$BinDir   = Join-Path $Root 'bin'
$Launcher = Join-Path $Root 'dark-tisp.ps1'
$Shim     = Join-Path $BinDir 'dark-tisp.cmd'

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
$script:Step = 0
function Section([string]$Text) { $script:Step++; Write-Host ""; Write-Host ("[{0:D2}] {1}" -f $script:Step, $Text) -ForegroundColor Cyan }
function Ok([string]$Text)      { Write-Host "  OK   $Text" -ForegroundColor Green }
function Warn([string]$Text)    { Write-Host "  WARN $Text" -ForegroundColor Yellow }
function Fail([string]$Text)    { Write-Host "  FAIL $Text" -ForegroundColor Red }
function Info([string]$Text)    { Write-Host "       $Text" -ForegroundColor DarkGray }

function Confirm-Step([string]$Question, [bool]$Default = $true) {
    if ($Yes) { return $true }
    $suffix = if ($Default) { '[Y/n]' } else { '[y/N]' }
    $answer = Read-Host "  ? $Question $suffix"
    if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
    return $answer.Trim().ToLower() -in @('y', 'yes')
}

function Update-SessionPath {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user    = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = (@($machine, $user) | Where-Object { $_ }) -join ';'
}

function Find-Python {
    foreach ($c in @(
            [pscustomobject]@{ Name = 'py';      Args = @('-3') },
            [pscustomobject]@{ Name = 'python';  Args = @() },
            [pscustomobject]@{ Name = 'python3'; Args = @() })) {
        $cmd = Get-Command $c.Name -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        # The Microsoft Store "python" placeholder prints nothing and fails the version probe below.
        $pyArgs = $c.Args
        try {
            # No double quotes in the probe: Windows PowerShell 5.1 strips them from native arguments.
            $num = & $cmd.Source @pyArgs -c 'import sys; print(sys.version_info[0] * 100 + sys.version_info[1])' 2>$null
            if ($LASTEXITCODE -eq 0 -and [int]$num -ge 309) {
                return [pscustomobject]@{ Exe = $cmd.Source; Version = ('{0}.{1}' -f [math]::Floor([int]$num / 100), ([int]$num % 100)) }
            }
        } catch { }
    }
    return $null
}

function Test-DockerEngine {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { return $false }
    & docker info --format '{{.ServerVersion}}' *> $null
    return ($LASTEXITCODE -eq 0)
}

function Find-DockerDesktopExe {
    $candidates = @((Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'))
    if ($DockerInstallDir) { $candidates = @((Join-Path $DockerInstallDir 'Docker Desktop.exe')) + $candidates }
    foreach ($p in $candidates) { if (Test-Path $p) { return $p } }
    return $null
}

function Wait-DockerEngine([int]$TimeoutSeconds = 300) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        Update-SessionPath
        if (Test-DockerEngine) { return $true }
        Start-Sleep -Seconds 5
    }
    return $false
}

function Invoke-Winget([string[]]$WingetArgs) {
    & winget @WingetArgs --accept-source-agreements --accept-package-agreements --disable-interactivity
    return $LASTEXITCODE
}

# ---------------------------------------------------------------------------
# uninstall
# ---------------------------------------------------------------------------
if ($Uninstall) {
    Section 'Remove the dark-tisp command'
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @($userPath -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ne $BinDir.TrimEnd('\')) })
    [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User')
    Ok "removed $BinDir from your PATH"
    Info 'Platform containers and data are untouched. To delete them:  .\dark-tisp.ps1 down --volumes'
    Info "To remove the toolkit's Python environment: delete $Root\DARK-TISP\.venv"
    exit 0
}

Write-Host ''
Write-Host '  DARK-TISP installer - Threat Intelligence Sharing Platform' -ForegroundColor Cyan
Write-Host "  project: $Root" -ForegroundColor DarkGray

# ---------------------------------------------------------------------------
# 1. winget
# ---------------------------------------------------------------------------
Section 'Package manager (winget)'
$haveWinget = [bool](Get-Command winget -ErrorAction SilentlyContinue)
if ($haveWinget) { Ok 'winget available' }
elseif ($SkipPrerequisites) { Warn 'winget not found (only needed to install missing prerequisites)' }
else { Warn 'winget not found - install "App Installer" from the Microsoft Store to allow automatic installs' }

# ---------------------------------------------------------------------------
# 2. Python
# ---------------------------------------------------------------------------
Section 'Python 3.9+'
$py = Find-Python
if ($py) {
    Ok "Python $($py.Version) ($($py.Exe))"
} elseif ($SkipPrerequisites -or -not $haveWinget) {
    Fail 'Python 3.9+ not found. Install it from https://www.python.org/downloads/ (tick "Add python.exe to PATH") and re-run.'
    exit 1
} elseif (Confirm-Step ('Python is missing. Install Python 3.12' + $(if ($PythonTargetDir) { " (to $PythonTargetDir)" } else { '' }) + ' with winget?')) {
    $pyOverride = '/quiet InstallAllUsers=0 PrependPath=1 Include_launcher=1'
    if ($PythonTargetDir) { $pyOverride += " TargetDir=$PythonTargetDir" }
    $rc = Invoke-Winget @('install', '--exact', '--id', 'Python.Python.3.12', '--scope', 'user', '--override', $pyOverride)
    Update-SessionPath
    $py = Find-Python
    if (-not $py) { Fail "Python installation did not complete (winget exit $rc). Install it manually and re-run."; exit 1 }
    Ok "Python $($py.Version) installed"
} else {
    Fail 'Python is required.'; exit 1
}

# ---------------------------------------------------------------------------
# 3. DARK-TISP Python environment
# ---------------------------------------------------------------------------
Section 'DARK-TISP toolkit'
& $Launcher version
if ($LASTEXITCODE -ne 0) { Fail 'Could not set up the DARK-TISP Python environment.'; exit 1 }
Ok "Python environment ready ($Root\DARK-TISP\.venv)"

# ---------------------------------------------------------------------------
# 4. Register the 'dark-tisp' command
# ---------------------------------------------------------------------------
Section "Register the 'dark-tisp' command"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$shimText = "@echo off`r`nrem DARK-TISP command shim (created by install.ps1)`r`n" +
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0..\dark-tisp.ps1`" %*`r`n" +
            "exit /b %ERRORLEVEL%`r`n"
Set-Content -Path $Shim -Value $shimText -Encoding ascii -NoNewline
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$entries = @($userPath -split ';' | Where-Object { $_ })
if ($entries | Where-Object { $_.TrimEnd('\') -eq $BinDir.TrimEnd('\') }) {
    Ok "$BinDir already on your PATH"
} else {
    [Environment]::SetEnvironmentVariable('Path', (($entries + $BinDir) -join ';'), 'User')
    Ok "added $BinDir to your PATH"
}
Update-SessionPath
Ok "'dark-tisp' works in any NEW terminal window (cmd or PowerShell)"

# ---------------------------------------------------------------------------
# 5. WSL 2 + Docker Desktop
# ---------------------------------------------------------------------------
Section 'Docker Desktop (WSL 2 engine)'
if (Test-DockerEngine) {
    $ver = & docker info --format '{{.ServerVersion}}' 2>$null
    Ok "Docker engine running (server $ver)"
} else {
    $exe = Find-DockerDesktopExe
    if (-not $exe -and -not (Get-Command docker -ErrorAction SilentlyContinue)) {
        if ($SkipPrerequisites -or -not $haveWinget) {
            Fail 'Docker Desktop is not installed. Install it (https://docs.docker.com/desktop/install/windows-install/),'
            Info "or re-run without -SkipPrerequisites. The 'dark-tisp' command is already registered."
            exit 1
        }
        & wsl.exe --status *> $null
        if ($LASTEXITCODE -ne 0) {
            Warn 'WSL 2 is not enabled.'
            if (Confirm-Step 'Enable WSL 2 now (administrator prompt; a reboot is required afterwards)?') {
                Start-Process wsl.exe -ArgumentList '--install', '--no-distribution' -Verb RunAs -Wait
                Warn 'Reboot Windows, then run this installer again.'
                exit 3
            }
            Fail 'Docker Desktop needs WSL 2.'; exit 1
        }
        $override = 'install --quiet --accept-license --backend=wsl-2'
        if ($DockerInstallDir) {
            Info "Docker Desktop will be installed to $DockerInstallDir"
            New-Item -ItemType Directory -Force -Path $DockerInstallDir | Out-Null
            $override += " --installation-dir=`"$DockerInstallDir`""
        }
        if ($DockerDataRoot) {
            Info "Docker images and volumes will be stored in $DockerDataRoot"
            New-Item -ItemType Directory -Force -Path $DockerDataRoot | Out-Null
            $override += " --wsl-default-data-root=`"$DockerDataRoot`""
        }
        if (-not (Confirm-Step 'Install Docker Desktop with winget (administrator prompt)?')) { Fail 'Docker Desktop is required.'; exit 1 }
        $rc = Invoke-Winget @('install', '--exact', '--id', 'Docker.DockerDesktop', '--override', $override)
        Update-SessionPath
        $exe = Find-DockerDesktopExe
        if (-not $exe) { Fail "Docker Desktop installation did not complete (winget exit $rc)."; exit 1 }
        Ok "Docker Desktop installed ($exe)"
        Warn 'If Windows asks you to sign out or reboot, do so and run this installer again.'
    } else {
        Ok 'Docker Desktop installed but the engine is not running'
    }
    if ($exe) {
        Info 'starting Docker Desktop and waiting for the engine (up to 5 minutes)...'
        Start-Process -FilePath $exe | Out-Null
    } else {
        Warn 'Start Docker Desktop from the Start menu; waiting for the engine...'
    }
    if (-not (Wait-DockerEngine 300)) {
        Fail 'Docker engine did not start. Open Docker Desktop, finish its first-run screens, then run this installer again.'
        exit 1
    }
    Ok 'Docker engine running'
}

$compose = & docker compose version --short 2>$null
if ($LASTEXITCODE -ne 0) { Fail 'Docker Compose v2 plugin missing - update Docker Desktop.'; exit 1 }
Ok "Docker Compose v$compose"

$memGiB = [math]::Round(([double](& docker info --format '{{.MemTotal}}' 2>$null)) / 1GB, 1)
if ($memGiB -lt 8) { Warn "Docker has $memGiB GiB memory; TISP needs 8 GiB minimum (10+ recommended). Raise it in Docker Desktop > Settings > Resources." }
else { Ok "Docker memory: $memGiB GiB" }

# ---------------------------------------------------------------------------
# 6. Pre-flight + deployment
# ---------------------------------------------------------------------------
Section 'Pre-flight checks'
$doctorArgs = @('doctor')
if ($With) { $doctorArgs += @('--with', $With) }
& $Launcher @doctorArgs
if ($LASTEXITCODE -ne 0) {
    Fail 'Pre-flight checks failed - fix the FAIL items above and run:  dark-tisp'
    exit 2
}

if ($NoStart) {
    Section 'Done'
    Ok 'Installation complete. Start the platform any time with:  dark-tisp'
    exit 0
}

Section 'Deploy the platform (dark-tisp up)'
$upArgs = @('up')
if ($With)   { $upArgs += @('--with', $With) }
if ($Domain) { $upArgs += @('--domain', $Domain) }
if ($Yes)    { $upArgs += @('--yes') }
& $Launcher @upArgs
exit $LASTEXITCODE
