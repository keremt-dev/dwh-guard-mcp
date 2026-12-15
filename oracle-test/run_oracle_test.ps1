# Oracle entegrasyon testini uçtan uca çalıştırır: container'ı başlatır, hazır olmasını bekler,
# veriyi yükler ve testleri koşar. Podman ya da Docker gerekir (Podman varsa o kullanılır).
#   .\oracle-test\run_oracle_test.ps1 -AcceptOracleTerms        # proje kökünden
#   .\oracle-test\run_oracle_test.ps1 -AcceptOracleTerms -Down  # bitince container'ı kaldır
# LİSANS: -AcceptOracleTerms, Oracle Free Use Terms and Conditions koşullarını
# (https://www.oracle.com/downloads/licenses/oracle-free-license.html) okuyup kabul ettiğiniz anlamına gelir;
# verilmezse betik container'ı BAŞLATMAZ.
# UYARI: Tohumlama DWH ve AI_READONLY kullanıcılarını SİLER ve yeniden oluşturur; yalnızca bu betiğin
# başlattığı yerel container'a (127.0.0.1) karşı çalışır. Paylaşılan ya da müşteri veritabanında çalıştırmayın.
# Gereken sürücü: pip install oracledb
param(
    [string]$Python = ".\.venv\Scripts\python.exe",
    [int]$Port = 51521,
    [string]$Engine = "",
    [string]$OracleFreeTag = "latest-lite",
    [switch]$AcceptOracleTerms,
    [switch]$Down
)
if (-not $AcceptOracleTerms) {
    throw "Oracle Database Free imajı Oracle Free Use Terms and Conditions kapsamındadır. Koşulları okuyup kabul ediyorsanız -AcceptOracleTerms ile çalıştırın."
}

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

$name = "dwh-guard-oracle"
$seed = Join-Path $kit "seed_oracle.py"
& $Engine rm -f $name 2>$null | Out-Null
& $Engine run -d --name $name -p "127.0.0.1:${Port}:1521" --env-file $envFile `
    "container-registry.oracle.com/database/free:$OracleFreeTag"
if ($LASTEXITCODE -ne 0) { throw "Oracle container'ı başlatılamadı" }
Write-Host "Oracle'ın açılması bekleniyor (ilk açılış 1-3 dk sürebilir)..."

$env:PYTHONIOENCODING = "utf-8"
& $Python $seed localhost $Port --wait-only
if ($LASTEXITCODE -ne 0) { & $Engine logs --tail 50 $name; throw "Oracle zamanında açılmadı" }

$env:ORACLE_TEST_HOST = "localhost"
$env:ORACLE_TEST_PORT = "$Port"
& $Python -m pytest -q -rA -s tests\test_oracle_integration.py
$code = $LASTEXITCODE

if ($Down) { & $Engine rm -f $name | Out-Null }
exit $code
