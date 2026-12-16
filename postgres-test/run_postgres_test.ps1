# PostgreSQL entegrasyon testini uçtan uca çalıştırır: container'ı başlatır, hazır olmasını bekler,
# veriyi yükler ve testleri koşar. Podman ya da Docker gerekir (Podman varsa o kullanılır).
#   .\postgres-test\run_postgres_test.ps1              # proje kökünden
#   .\postgres-test\run_postgres_test.ps1 -Down        # bitince container'ı kaldır
# UYARI: Tohumlama tabloları SİLER ve yeniden oluşturur; yalnızca bu betiğin başlattığı yerel container'a
# (127.0.0.1) karşı çalışır. Paylaşılan ya da müşteri veritabanında çalıştırmayın.
# Gereken sürücü: pip install "psycopg[binary]"
param(
    [string]$Python = ".\.venv\Scripts\python.exe",
    [int]$Port = 55432,
    [string]$Engine = "",
    [string]$PostgresVersion = "17-alpine",
    [switch]$Down
)

$ErrorActionPreference = "Stop"
$kit = $PSScriptRoot
$envFile = Join-Path $kit "test.env"
& $Python (Join-Path $kit "..\tests\gen_test_env.py") (Split-Path $kit -Leaf)
if ($LASTEXITCODE -ne 0) { throw "test.env üretilemedi" }

if (-not $Engine) {
    if (Get-Command podman -ErrorAction SilentlyContinue) { $Engine = "podman" }
    elseif (Test-Path "C:\Program Files\RedHat\Podman\podman.exe") { $Engine = "C:\Program Files\RedHat\Podman\podman.exe" }
    elseif (Get-Command docker -ErrorAction SilentlyContinue) { $Engine = "docker" }
    else { throw "Podman ya da Docker bulunamadı." }
}
Write-Host "Konteyner motoru: $Engine"
& $Engine info 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Konteyner motoruna bağlanılamadı. Podman için: podman machine start" }

$name = "dwh-guard-postgres"
$seed = Join-Path $kit "seed_postgres.py"
& $Engine rm -f $name 2>$null | Out-Null
& $Engine run -d --name $name -p "127.0.0.1:${Port}:5432" --env-file $envFile -e POSTGRES_DB=dwhtest `
    "docker.io/library/postgres:$PostgresVersion"
if ($LASTEXITCODE -ne 0) { throw "PostgreSQL container'ı başlatılamadı" }
Write-Host "PostgreSQL'in açılması bekleniyor..."

$env:PYTHONIOENCODING = "utf-8"
& $Python $seed localhost $Port --wait-only
if ($LASTEXITCODE -ne 0) { & $Engine logs --tail 50 $name; throw "PostgreSQL zamanında açılmadı" }

$env:POSTGRES_TEST_HOST = "localhost"
$env:POSTGRES_TEST_PORT = "$Port"
& $Python -m pytest -q -rA -s tests\test_postgres_integration.py
$code = $LASTEXITCODE

if ($Down) { & $Engine rm -f $name | Out-Null }
exit $code
