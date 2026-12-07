# 演示用：翻转云端密文包中的 1 个字节（现场"篡改"）
#
# 默认改倒数第 100 字节，落在密文区：
#   包格式 = u32 klen ‖ u32 clen ‖ wrapped_key ‖ ciphertext ‖ sig(64)
# 倒数 64 字节是签名，再往前是密文，所以 -OffsetFromEnd 100 一定在密文内。
# 不要改前 8 字节的长度头——那会变成"解码失败"，而不是"验签失败"，
# 讲解口径就错了。
#
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\tamper_byte.ps1 `
#       -Path cloud-data\pkg-000001.bin
#   # 恢复：把备份覆盖回去
#   Copy-Item cloud-data\pkg-000001.bin.bak cloud-data\pkg-000001.bin -Force

param(
    [Parameter(Mandatory = $true)][string]$Path,
    [int]$OffsetFromEnd = 100
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Path)) {
    Write-Host "ERROR missing file: $Path" -ForegroundColor Red
    exit 2
}

$bytes = [System.IO.File]::ReadAllBytes($Path)
if ($bytes.Length -le $OffsetFromEnd) {
    Write-Host "ERROR file too small: $($bytes.Length) bytes" -ForegroundColor Red
    exit 2
}

# 首次篡改前留一份原始备份，恢复时直接覆盖
$backup = "${Path}.bak"
if (-not (Test-Path -LiteralPath $backup)) {
    Copy-Item -LiteralPath $Path -Destination $backup
    Write-Host "backup -> $backup"
}

$idx = $bytes.Length - $OffsetFromEnd
$old = $bytes[$idx]
$bytes[$idx] = $old -bxor 0x01
[System.IO.File]::WriteAllBytes($Path, $bytes)

Write-Host ("flipped offset {0} (from end {1}): 0x{2:x2} -> 0x{3:x2}" -f `
    $idx, $OffsetFromEnd, $old, $bytes[$idx])
Write-Host ("file size unchanged: {0} bytes" -f $bytes.Length)
