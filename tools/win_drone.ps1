# A1-36 Windows-hosted drone dashboard :8899 (ASCII only for PS 5.1).
# Serves the drone page + 3D twin from WINDOWS (stable localhost), receiving
# SITL telemetry relayed from WSL (tools\wsl_sitl.sh) on UDP 14550.
#
# NOTE: launch python directly via Start-Process, NOT through a cmd for-loop.
# Wrapping python in cmd.exe/for breaks pymavlink import in the child process
# (observed: the bridge silently disables itself).
#
# One-time (admin): allow inbound UDP 14550 from WSL:
#   netsh advfirewall firewall add rule name="A1-36 WSL MAVLink" dir=in action=allow protocol=UDP localport=14550
param([int]$Port = 8899, [int]$MavPort = 14550)

$ErrorActionPreference = "Continue"
$Repo = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
Set-Location $Repo
$LogDir = "$Repo\webviz\logs"
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
$ServerPy = "$Repo\webviz\server.py"
$TailArgs = "$LogDir\cloud.log,$LogDir\gcs.log,$LogDir\terminal.log,$LogDir\attacker.log,$LogDir\uplink.log,$LogDir\piterm.log"

# Stop any stale 8899 dashboard (the previous python; there is no cmd wrapper now).
Get-WmiObject Win32_Process -Filter "Name='python.exe'" | Where-Object {
  $_.CommandLine -like "*--port $Port*"
} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Get-Process cmd -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -eq "A1-36-drone" } | Stop-Process -Force
Start-Sleep 2

# Pick a python that actually has pymavlink. The user's PowerShell profile may
# put Anaconda ahead of the Python that has pymavlink on PATH, and
# Start-Process "python" can land on yet another interpreter. Probe candidates.
$cands = @(
  "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
  "$env:LOCALAPPDATA\Programs\Python\Python310\python.exe",
  "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
  "C:\Python313\python.exe",
  "D:\Anaconda\python.exe",
  "python"
)
$pyExe = ""
foreach ($c in $cands) {
  try {
    & $c -c "import pymavlink" *> $null
    if ($LASTEXITCODE -eq 0) { $pyExe = $c; break }
  } catch { }
}
if (-not $pyExe) { $pyExe = "python" }
Write-Host "python: $pyExe"
$env:PYTHONNOUSERSITE = ""

Start-Process -FilePath $pyExe -WindowStyle Hidden -ArgumentList @(
  "-u", $ServerPy, "--host", "0.0.0.0", "--port", "$Port",
  "--mavlink", "udpin:0.0.0.0:$MavPort", "--log", $TailArgs
)
Start-Sleep 4
try {
  $h = Invoke-RestMethod -TimeoutSec 8 "http://127.0.0.1:$Port/api/drone"
  Write-Host ("drone dashboard: http://127.0.0.1:{0}  bridge={1}" -f $Port, $h.enabled)
} catch {
  Write-Host "dashboard not answering; check $LogDir\droneweb.log"
}
Write-Host "telemetry in from WSL on udp:$MavPort (run tools\wsl_sitl.sh start in WSL)"
