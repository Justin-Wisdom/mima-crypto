# A1-36 stop single-PC demo (Windows). ASCII-only for PS 5.1.
Get-Process gcs, terminal, cloud -ErrorAction SilentlyContinue | Stop-Process -Force
Get-WmiObject Win32_Process -Filter "Name='python.exe'" | Where-Object {
  ($_.CommandLine -like "*attacker.py*") -or ($_.CommandLine -like "*webviz/server.py*") -or ($_.CommandLine -like "*send_mavlink.py*")
} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Write-Host "single-pc demo stopped"
