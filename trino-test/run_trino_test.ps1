# Trino entegrasyon testini uçtan uca çalıştırır: container'ı başlatır, hazır olmasını bekler,
# veriyi yükler ve testleri koşar. Docker ya da Podman gerekir (hangisi varsa o kullanılır).
#   .\trino-test\run_trino_test.ps1                 # proje kökünden
#   .\trino-test\run_trino_test.ps1 -Down           # bitince container'ı kaldır
#   .\trino-test\run_trino_test.ps1 -Engine podman -TrinoVersion 479
param(
    [string]$Python = ".\.venv\Scripts\python.exe",
    [int]$Port = 8080,
    [string]$Engine = "",
    [string]$TrinoVersion = "latest",
    [switch]$Down
)
$ErrorActionPreference = "Stop"
$name = "dwh-guard-trino"

if (-not $Engine) {
    if (Get-Command docker -ErrorAction SilentlyContinue) { $Engine = "docker" }
    elseif (Get-Command podman -ErrorAction SilentlyContinue) { $Engine = "podman" }
    elseif (Test-Path "C:\Program Files\RedHat\Podman\podman.exe") { $Engine = "C:\Program Files\RedHat\Podman\podman.exe" }
    else { throw "Docker ya da Podman bulunamadı." }
}
Write-Host "Konteyner motoru: $Engine"

$etc = (Resolve-Path (Join-Path $PSScriptRoot "etc")).Path -replace "\\", "/"
& $Engine rm -f $name 2>$null | Out-Null
& $Engine run -d --name $name -p "${Port}:8080" `
    -v "${etc}/catalog/memory.properties:/etc/trino/catalog/memory.properties:ro" `
    -v "${etc}/access-control.properties:/etc/trino/access-control.properties:ro" `
    -v "${etc}/rules.json:/etc/trino/rules.json:ro" `
    "docker.io/trinodb/trino:$TrinoVersion"
if ($LASTEXITCODE -ne 0) { throw "Trino container'ı başlatılamadı" }

Write-Host "Trino'nun açılması bekleniyor (ilk açılış 30-90 sn sürebilir)..."
$deadline = (Get-Date).AddMinutes(5)
$ready = $false
while (-not $ready -and (Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 3
    try {
        $info = Invoke-RestMethod -Uri "http://localhost:$Port/v1/info" -TimeoutSec 3
        $ready = -not $info.starting
    } catch { }
}
if (-not $ready) { & $Engine logs --tail 50 $name; throw "Trino zamanında açılmadı" }
Write-Host "Trino hazır: $((Invoke-RestMethod "http://localhost:$Port/v1/info").nodeVersion.version)"

$env:TRINO_TEST_HOST = "localhost"
$env:TRINO_TEST_PORT = "$Port"
$env:PYTHONIOENCODING = "utf-8"
& $Python -m pytest -q -rA -s tests\test_trino_integration.py
$code = $LASTEXITCODE

if ($Down) { & $Engine rm -f $name | Out-Null }
exit $code
