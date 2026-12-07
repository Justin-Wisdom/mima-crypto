# A1-36 one-key single-PC demo (Windows / PowerShell 5.1).
# ASCII-only on purpose: PS 5.1 misparses UTF-8 without BOM.
# Topology lives in tools/topo.env (all 127.0.0.1 now; change IPs to split machines later).
# Usage:
#   powershell -ExecutionPolicy Bypass -File tools\single_pc.ps1 [-Count 60] [-NoAttacker] [-NoWeb] [-NoUplink]
param(
  [int]$Count = 0,
  [switch]$NoAttacker,
  [switch]$NoWeb,
  [switch]$NoUplink
)

$ErrorActionPreference = "Continue"
$Repo = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
Set-Location $Repo

$Cfg = @{}
$rawTopo = [IO.File]::ReadAllText("$Repo\tools\topo.env", [Text.Encoding]::UTF8)
foreach ($m in [regex]::Matches($rawTopo, '(?m)^\s*([A-Z_]+)\s*=\s*(\S+)\s*$')) {
  $Cfg[$m.Groups[1].Value] = $m.Groups[2].Value
}
foreach ($k in @("DRONE_SIM_HOST","DRONE_SIM_PORT","GCS_ADDR","GCS_AUTH","ATTACKER_LISTEN","CLOUD_ADDR","WEB_PORT","COUNT","ATTACK_AFTER")) {
  if (-not $Cfg.ContainsKey($k)) { Write-Host "topo.env MISSING $k"; exit 1 }
}
if ($Count -gt 0) { $Cfg["COUNT"] = "$Count" }
$count = [int]$Cfg["COUNT"]
$attackAfter = [int]$Cfg["ATTACK_AFTER"]
$webPort = $Cfg["WEB_PORT"]
$gcsAddr = $Cfg["GCS_ADDR"]
$gcsAuth = $Cfg["GCS_AUTH"]
$atkListen = $Cfg["ATTACKER_LISTEN"]
$cloudAddr = $Cfg["CLOUD_ADDR"]
$sitlHost = $Cfg["DRONE_SIM_HOST"]
$sitlPort = $Cfg["DRONE_SIM_PORT"]
$toAddr = $atkListen
if ($NoAttacker) { $toAddr = $gcsAddr }

$LogDir = "$Repo\webviz\logs"
$CloudExe = "$Repo\target\debug\cloud.exe"
$GcsExe = "$Repo\target\debug\gcs.exe"
$TermExe = "$Repo\target\debug\terminal.exe"
$WebLog = "$LogDir\web.log"
$TailArgs = "$LogDir\cloud.log,$LogDir\gcs.log,$LogDir\terminal.log,$LogDir\attacker.log,$LogDir\uplink.log"
Write-Host "topo: SIM=${sitlHost}:${sitlPort} GCS=${gcsAddr}/${gcsAuth} ATK=$atkListen CLOUD=$cloudAddr WEB=$webPort COUNT=$count"

function Start-Logged($Title, $CmdLine, $SvcLog) {
  # NOTE: CmdLine must not contain double-quotes (repo path has no spaces).
  # Quotes here break cmd.exe parsing and the service silently never starts.
  # Each service owns its file: sharing one demo.log fails on Windows
  # (cmd >> holds an exclusive lock, other services cannot open it).
  $full = "title " + $Title + " & " + $CmdLine + " >> " + $SvcLog + " 2>&1"
  Start-Process -FilePath "cmd.exe" -WindowStyle Minimized -ArgumentList "/c", $full
}

Write-Host "[0/6] cleanup"
Get-Process gcs, terminal, cloud -ErrorAction SilentlyContinue | Stop-Process -Force
Get-WmiObject Win32_Process -Filter "Name='python.exe'" | Where-Object {
  ($_.CommandLine -like "*attacker.py*") -or ($_.CommandLine -like "*webviz/server.py*") -or ($_.CommandLine -like "*send_mavlink.py*")
} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

Write-Host "[1/6] build"
cargo build -p terminal -p gcs -p cloud -p sm2 2>&1 | Select-Object -Last 3
if ($LASTEXITCODE -ne 0) { Write-Host "build FAILED"; exit 1 }

Write-Host "[2/6] keys + payload"
if (-not (Test-Path "$Repo\device_sk.hex")) {
  cargo run -q -p sm2 --example genkeys -- device 2>&1 | Out-Null
  cargo run -q -p sm2 --example genkeys -- gcs 2>&1 | Out-Null
  cargo run -q -p sm2 --example genkeys -- user 2>&1 | Out-Null
}
if (-not (Test-Path "$Repo\flight-cam.bin")) {
  $bytes = New-Object byte[] 200000
  (New-Object Random).NextBytes($bytes)
  [IO.File]::WriteAllBytes("$Repo\flight-cam.bin", $bytes)
}

New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
Remove-Item "$LogDir\*.log" -Force -ErrorAction SilentlyContinue
"" | Out-File -Encoding utf8 "$LogDir\uplink.log"

Write-Host "[3/6] start cloud/gcs/attacker/web/terminal"
Start-Logged "A1-36-cloud" "$CloudExe server --addr $cloudAddr --dir $Repo\cloud-data --device-pk $Repo\device_pk.hex" "$LogDir\cloud.log"
Start-Sleep 1
Start-Logged "A1-36-gcs" "$GcsExe listen --sk $Repo\gcs_sk.hex --peer-pk $Repo\device_pk.hex --addr $gcsAddr --auth $gcsAuth --selftest-attacks --count $count" "$LogDir\gcs.log"
Start-Sleep 1
if (-not $NoAttacker) {
  Start-Logged "A1-36-attacker" "python $Repo\tools\attacker.py --listen $atkListen --target $gcsAddr --attack-after $attackAfter" "$LogDir\attacker.log"
  Start-Sleep 1
}
if (-not $NoWeb) {
  Start-Logged "A1-36-web" "python $Repo\webviz\server.py --port $webPort --log $TailArgs" "$WebLog"
  Start-Sleep 1
}
Start-Logged "A1-36-terminal" "$TermExe --sk $Repo\device_sk.hex --peer-pk $Repo\gcs_pk.hex --sitl udpin:${sitlHost}:${sitlPort} --to $toAddr --auth $gcsAuth --count $count" "$LogDir\terminal.log"
Start-Sleep 2

Write-Host "[4/6] drone telemetry source"
python "$Repo\tools\send_mavlink.py" $count $sitlHost $sitlPort
Start-Sleep 3

Write-Host "[5/6] uplink + fetch"
if (-not $NoUplink) {
  # NOTE: run via cmd with byte redirect (no PS pipe decode) so UTF-8 log stays clean.
  # Tee-Object would re-encode as UTF-16 and garble the log.
  $UpLog = "$LogDir\uplink.log"
  cmd /c "$TermExe uplink --sk $Repo\device_sk.hex --user-pk $Repo\user_pk.hex --file $Repo\flight-cam.bin --cloud $cloudAddr >> $UpLog 2>&1"
  cmd /c "$CloudExe user --addr $cloudAddr list >> $UpLog 2>&1"
  cmd /c "$CloudExe user --addr $cloudAddr fetch 000001 --sk $Repo\user_sk.hex --device-pk $Repo\device_pk.hex -o $Repo\out-single.bin >> $UpLog 2>&1"
  Get-Content $UpLog -Encoding UTF8 -Tail 6
  $a = Get-Item "$Repo\flight-cam.bin"
  $b = Get-Item "$Repo\out-single.bin" -ErrorAction SilentlyContinue
  if (($b) -and ($a.Length -eq $b.Length)) { Write-Host "replay OK" } else { Write-Host "replay CHECK FAILED" }
}

Write-Host "[6/6] result"
Write-Host "dashboard: http://127.0.0.1:$webPort"
Write-Host "logs: $LogDir"
Select-String -Path "$LogDir\*.log" -Pattern "link1|selftest|count|attacker|ATTITUDE|SM2|3/3|9610|OK |pkg-|wrote" | Select-Object -Last 22
Write-Host ""
Write-Host "stop: powershell -ExecutionPolicy Bypass -File tools\stop_single_pc.ps1"
