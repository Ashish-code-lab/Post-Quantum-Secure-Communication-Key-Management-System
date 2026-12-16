# Keeps the KME running: restarts it 5 seconds after any exit or crash.
# Started at boot by the "PQC KME" scheduled task that setup.ps1 creates.
$ErrorActionPreference = "Continue"
Set-Location -LiteralPath $PSScriptRoot
$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$config = Join-Path $PSScriptRoot "node\kme.json"
$logDir = Join-Path $PSScriptRoot "logs"
$log = Join-Path $logDir "kme.log"
$errLog = Join-Path $logDir "kme.stderr.log"
$supLog = Join-Path $logDir "supervisor.log"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

while ($true) {
    $proc = Start-Process -FilePath $python -NoNewWindow -Wait -PassThru `
        -ArgumentList @("kme.py", "--config", "`"$config`"", "--log-file", "`"$log`"") `
        -RedirectStandardError $errLog
    $code = $proc.ExitCode
    $msg = "$(Get-Date -Format s) kme.py exited with code $code; restarting in 5 s"
    if ($code -eq 101) {
        $msg += " (code 101 = .venv cannot find its base Python; install Python 'for all users' and re-run setup.ps1)"
    }
    $tail = Get-Content -LiteralPath $errLog -Tail 5 -ErrorAction SilentlyContinue
    if ($tail) { $msg += [Environment]::NewLine + "    " + ($tail -join ([Environment]::NewLine + "    ")) }
    Add-Content -LiteralPath $supLog -Value $msg
    Start-Sleep -Seconds 5
}
