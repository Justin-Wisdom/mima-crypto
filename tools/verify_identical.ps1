# 演示用：源文件与恢复文件一致性比对（现场投屏）
#
# 为什么单独写：看板上的「逐字节一致」是 app.js 写死的，收到
# `[user] 已写出 …` 就标通过，并不真的比对文件。评委看到的那一行
# 不能当证据，必须以本脚本输出为准。
#
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\verify_identical.ps1 `
#       -Source flight-cam.mp4 -Restored out.mp4

param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$Restored
)

$ErrorActionPreference = 'Stop'

foreach ($p in @($Source, $Restored)) {
    if (-not (Test-Path -LiteralPath $p)) {
        Write-Host "RESULT=ERROR missing file: $p" -ForegroundColor Red
        exit 2
    }
}

$srcLen = (Get-Item -LiteralPath $Source).Length
$rstLen = (Get-Item -LiteralPath $Restored).Length
$srcHash = (Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash
$rstHash = (Get-FileHash -LiteralPath $Restored -Algorithm SHA256).Hash

Write-Host ''
Write-Host ("src      = {0} bytes  {1}" -f $srcLen, $Source)
Write-Host ("restored = {0} bytes  {1}" -f $rstLen, $Restored)
Write-Host ("sha256 src      = {0}" -f $srcHash)
Write-Host ("sha256 restored = {0}" -f $rstHash)
Write-Host ''

if (($srcLen -eq $rstLen) -and ($srcHash -eq $rstHash)) {
    Write-Host 'RESULT=IDENTICAL' -ForegroundColor Green
    exit 0
}

Write-Host 'RESULT=MISMATCH' -ForegroundColor Red
exit 1
