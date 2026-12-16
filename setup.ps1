<#
.SYNOPSIS
  Installs the PQC key service on this PC.

.DESCRIPTION
  Without parameters: installs Python dependencies, runs the self-tests and creates
  demo certificates (single-machine demo).

  With -NodeDir (production, one PC of the key network):
    1. installs the Python dependencies into .venv and runs the self-tests
    2. copies this PC's folder (made by make_network.py) to .\node and validates it
    3. locks down the private key files
    4. opens the KME port in Windows Firewall for the peer PCs only
    5. registers the "PQC KME" scheduled task (starts at boot, restarts on crash)
    6. starts the KME and shows how many peer PCs it can reach

  Run from an elevated PowerShell (Run as Administrator) when using -NodeDir.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\setup.ps1 -NodeDir E:\deploy\PC07
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\setup.ps1 -Uninstall
#>
param(
    [string]$NodeDir,          # this PC's folder from make_network.py, e.g. E:\deploy\PC07
    [switch]$NoService,        # with -NodeDir: install and validate only, no firewall/task
    [switch]$SkipTests,
    [switch]$Uninstall         # remove the scheduled task and firewall rule
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot
$TaskName = "PQC KME"
$RuleName = "PQC KME"
$FileRuleName = "PQC File Transfer"   # secure_file.py receive, port 9443
$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$nodeTarget = Join-Path $PSScriptRoot "node"

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Stop-Kme {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    }
    $mine = [Regex]::Escape($PSScriptRoot)
    Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='powershell.exe'" |
        Where-Object { $_.CommandLine -match "$mine.*(run_kme\.ps1|kme\.json)" -or
                       ($_.CommandLine -match 'kme\.py' -and $_.CommandLine -match $mine) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }

# Run a native command and capture stdout+stderr as text. (In Windows PowerShell 5.1,
# redirected stderr would otherwise become a terminating error.) $LASTEXITCODE is kept.
function Invoke-Native([scriptblock]$Command) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { & $Command 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $old }
}

# ---------------------------------------------------------------------------
if ($Uninstall) {
    if (-not (Test-Admin)) { throw "Run this from an elevated PowerShell (Run as Administrator)." }
    Step "Removing scheduled task and firewall rule"
    Stop-Kme
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName $FileRuleName -ErrorAction SilentlyContinue
    Write-Host "Removed. The program files and node\ folder were left in place."
    exit 0
}

$production = [bool]$NodeDir
if ($production -and -not $NoService -and -not (Test-Admin)) {
    throw "Installing the service needs Administrator rights. Open PowerShell with 'Run as Administrator' and run this again (or add -NoService)."
}
if ($production) {
    $NodeDir = (Resolve-Path -LiteralPath $NodeDir).Path
    if (-not (Test-Path -LiteralPath (Join-Path $NodeDir "kme.json"))) {
        throw "$NodeDir does not contain kme.json. Use the folder make_network.py created for this PC."
    }
}

# ---------------------------------------------------------------------------
Step "Checking Python"
$launcher = Get-Command py.exe -ErrorAction SilentlyContinue
if ($launcher) {
    $pythonArgs = @("-3")
} else {
    $launcher = Get-Command python.exe -ErrorAction SilentlyContinue
    if (-not $launcher) {
        throw "Python 3 is required. Install Python 3.10 or newer (choose 'Install for all users'), then run this script again."
    }
    $pythonArgs = @()
}
& $launcher.Source @pythonArgs -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if ($LASTEXITCODE -ne 0) { throw "Python 3.10 or newer is required." }

Step "Creating virtual environment and installing dependencies"
if ($production) { Stop-Kme }   # files in .venv may be in use by a running KME
$venvDir = Join-Path $PSScriptRoot ".venv"

function Install-Venv([switch]$Clear) {
    $venvArgs = @("-m", "venv")
    if ($Clear) { $venvArgs += "--clear" }
    & $launcher.Source @pythonArgs @venvArgs $venvDir
    if ($LASTEXITCODE -ne 0) { throw "Failed to create the virtual environment." }
    & $venvPython -m pip install --quiet --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw "Failed to upgrade pip." }
    & $venvPython -m pip install --quiet -r (Join-Path $PSScriptRoot "requirements.txt")
    if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }
}

function Test-Venv {
    # A .venv copied from another PC (or made with another Python version) keeps
    # compiled modules that cannot load here, while pip still reports them installed.
    Invoke-Native { & $venvPython -c "import _cffi_backend, cryptography.x509, OpenSSL.SSL" } | Out-Null
    return ($LASTEXITCODE -eq 0)
}

Install-Venv
if (-not (Test-Venv)) {
    Write-Host "  The existing .venv does not work with this PC's Python (probably copied from another PC). Rebuilding it..." -ForegroundColor Yellow
    Install-Venv -Clear
    if (-not (Test-Venv)) {
        throw "Python packages still fail to load after rebuilding .venv. Run: .venv\Scripts\python.exe -c `"import cryptography.x509`" to see the error."
    }
}

if (-not $SkipTests) {
    Step "Running self-tests (about 20 seconds)"
    $testOut = Invoke-Native { & $venvPython -m unittest test_pqtls test_kme test_secure_file }
    $testCode = $LASTEXITCODE
    $testOut | Where-Object { $_ -match "^(Ran |OK|FAILED)" } | ForEach-Object { Write-Host "  $_" }
    if ($testCode -ne 0) {
        $testOut | Select-Object -Last 30 | Write-Host
        throw "Self-test failed. Run: .venv\Scripts\python.exe -m unittest -v test_pqtls test_kme test_secure_file"
    }
}

# ---------------------------------------------------------------------------
if (-not $production) {
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot "certs\kme_a.pem"))) {
        Step "Creating demo certificates"
        & $venvPython make_certs.py --out certs --force demo
        if ($LASTEXITCODE -ne 0) { throw "Certificate generation failed." }
    }
    Write-Host "`nSetup complete (demo mode)." -ForegroundColor Green
    Write-Host "Key delivery API on this PC (two terminals):"
    Write-Host "  .\.venv\Scripts\python.exe kme.py --config config\kme_a.json"
    Write-Host "  .\.venv\Scripts\python.exe kme.py --config config\kme_b.json"
    Write-Host "  .\.venv\Scripts\python.exe kme_client.py --sae sae_alice status SAE_BOB"
    Write-Host "For a multi-PC network see docs\DEPLOYMENT.md (setup.ps1 -NodeDir <folder>)."
    exit 0
}

# ---------------------------------------------------------------------------
Step "Installing node folder $NodeDir"
if ((Resolve-Path -LiteralPath $NodeDir).Path -ne $nodeTarget) {
    New-Item -ItemType Directory -Force -Path $nodeTarget | Out-Null
    Copy-Item -Path (Join-Path $NodeDir "*") -Destination $nodeTarget -Force
}
New-Item -ItemType Directory -Force -Path (Join-Path $PSScriptRoot "logs") | Out-Null

$check = Invoke-Native { & $venvPython kme.py --config (Join-Path $nodeTarget "kme.json") --check }
if ($LASTEXITCODE -ne 0) { throw "node\kme.json is not valid: $($check -join ' ')" }
$summary = ($check | Where-Object { "$_" -like "OK *" }) -join ""
$peerHosts = (($check | Where-Object { "$_" -like "PEER_HOSTS *" }) -join "").Substring(11).Split(" ") |
    Where-Object { $_ }
Write-Host "  $summary"
$port = [int](Get-Content -Raw (Join-Path $nodeTarget "kme.json") | ConvertFrom-Json).listen.port

if ($NoService) {
    Write-Host "`nInstalled and validated (no service). Start manually with:" -ForegroundColor Green
    Write-Host "  .\.venv\Scripts\python.exe kme.py --config node\kme.json"
    exit 0
}

# The service runs as SYSTEM, which cannot start a Microsoft Store Python (code 101 in a loop).
$venvHome = (Get-Content -LiteralPath (Join-Path $PSScriptRoot ".venv\pyvenv.cfg") |
    Where-Object { $_ -match '^\s*home\s*=' }) -replace '^\s*home\s*=\s*', ''
if ($venvHome -match '\\WindowsApps\\') {
    throw "Python here is the Microsoft Store version ($venvHome), which the SYSTEM service cannot run. Uninstall it, install Python 3.12 from python.org with 'Install Python for all users', delete .venv and run setup again."
}
if ($venvHome -match '^[A-Za-z]:\\Users\\') {
    Write-Host "  Note: Python is installed for one user only ($venvHome). If the service keeps restarting with code 101, reinstall Python 'for all users'." -ForegroundColor Yellow
}

Step "Restricting access to private keys"
# SYSTEM runs the service; Administrators and the installing user keep access for local apps.
& icacls $nodeTarget /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "$($env:USERDOMAIN)\$($env:USERNAME):(OI)(CI)RX" | Out-Null

Step "Opening Windows Firewall port $port for the peer PCs"
$ipPeers = @($peerHosts | Where-Object { $_ -as [ipaddress] })
$remote = if ($ipPeers.Count -eq $peerHosts.Count -and $ipPeers.Count -gt 0) { $ipPeers } else { "LocalSubnet" }
Remove-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $RuleName -Direction Inbound -Protocol TCP -LocalPort $port `
    -RemoteAddress $remote -Action Allow -Profile Any | Out-Null
# secure_file.py receive listens on 9443 (encrypted file transfer between the same PCs).
Remove-NetFirewallRule -DisplayName $FileRuleName -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $FileRuleName -Direction Inbound -Protocol TCP -LocalPort 9443 `
    -RemoteAddress $remote -Action Allow -Profile Any | Out-Null
Write-Host "  allowed from: $(if ($remote -is [string]) { $remote } else { "$($remote.Count) peer IPs" })"

Step "Registering scheduled task '$TaskName' (starts at boot, restarts on crash)"
$action = New-ScheduledTaskAction -Execute "powershell.exe" -WorkingDirectory $PSScriptRoot `
    -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSScriptRoot\run_kme.ps1`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal `
    -Settings $settings -Force | Out-Null

Step "Starting the KME"
Start-ScheduledTask -TaskName $TaskName
$up = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    if (Test-NetConnection -ComputerName 127.0.0.1 -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue) {
        $up = $true; break
    }
}
if (-not $up) {
    Write-Host "`n  The KME is not listening on port $port. Last log lines:" -ForegroundColor Yellow
    foreach ($f in @("supervisor.log", "kme.stderr.log", "kme.log")) {
        $p = Join-Path $PSScriptRoot "logs\$f"
        if (Test-Path -LiteralPath $p) {
            Write-Host "  --- logs\$f"
            Get-Content -LiteralPath $p -Tail 8 | ForEach-Object { Write-Host "    $_" }
        }
    }
    $supLog = Join-Path $PSScriptRoot "logs\supervisor.log"
    if ((Test-Path -LiteralPath $supLog) -and
        (Get-Content -LiteralPath $supLog -Tail 3 | Where-Object { $_ -match 'code 101' })) {
        Write-Host "`n  Code 101: the service (running as SYSTEM) cannot start the Python that .venv was built from." -ForegroundColor Yellow
        Write-Host "  .venv\pyvenv.cfg says: home = $venvHome"
        if (-not (Test-Path -LiteralPath (Join-Path $venvHome "python.exe"))) {
            Write-Host "  That folder has no python.exe on this PC: .venv was copied or Python was removed. Delete .venv and run setup again." -ForegroundColor Yellow
        } elseif ($venvHome -match '^[A-Za-z]:\\Users\\') {
            Write-Host "  Python is installed for one user only. Reinstall Python 3.12 from python.org with 'Install Python for all users', delete .venv and run setup again." -ForegroundColor Yellow
        } else {
            Write-Host "  See docs\TROUBLESHOOTING.md, E5." -ForegroundColor Yellow
        }
    }
    $listener = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    if ($listener) {
        $owner = Get-Process -Id $listener[0].OwningProcess -ErrorAction SilentlyContinue
        Write-Host "  Port $port is already used by process $($listener[0].OwningProcess) ($($owner.ProcessName)). Close it (e.g. a kme.py started by hand) and re-run setup." -ForegroundColor Yellow
    }
    throw "The KME did not start. See the log lines above and docs\TROUBLESHOOTING.md."
}

Start-Sleep -Seconds 3
$healthJson = & $venvPython kme_client.py --node node --port $port --server-name localhost health
if ($LASTEXITCODE -eq 0) {
    $h = ($healthJson -join "`n") | ConvertFrom-Json
    $peersUp = @($h.peers | Where-Object { $_.state -eq "up" }).Count
    Write-Host "  $($h.kme_id) is running: $peersUp of $(@($h.peers).Count) peer PCs reachable so far."
    if ($peersUp -lt @($h.peers).Count) {
        Write-Host "  (PCs that are not installed yet show as down; they connect automatically once installed.)"
    }
} else {
    Write-Host "  KME is listening, but the health check failed. See logs\kme.log." -ForegroundColor Yellow
}

Write-Host "`nSetup complete. This PC's applications call https://localhost:$port (ETSI GS QKD 014)." -ForegroundColor Green
Write-Host "  status : .\.venv\Scripts\python.exe kme_client.py --node node health"
Write-Host "  logs   : logs\kme.log"
Write-Host "  remove : .\setup.ps1 -Uninstall"
