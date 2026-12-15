# SQL Server entegrasyon testini uçtan uca çalıştırır: container'ı başlatır, hazır olmasını bekler,
# veriyi yükler ve testleri koşar. Podman ya da Docker gerekir (Podman varsa o kullanılır).
#   .\mssql-test\run_mssql_test.ps1 -AcceptEula        # proje kökünden
#   .\mssql-test\run_mssql_test.ps1 -AcceptEula -Down  # bitince container'ı kaldır
# LİSANS: -AcceptEula, Microsoft SQL Server lisans koşullarını (https://go.microsoft.com/fwlink/?linkid=857698)
# okuyup kabul ettiğiniz anlamına gelir; verilmezse betik container'ı BAŞLATMAZ.
# UYARI: Tohumlama tabloları SİLER ve yeniden oluşturur; yalnızca bu betiğin başlattığı yerel container'a
# (127.0.0.1) karşı çalışır. Paylaşılan ya da müşteri veritabanında çalıştırmayın.
# Gerekenler: pip install pyodbc  ve  "ODBC Driver 17/18 for SQL Server"
param(
    [string]$Python = ".\.venv\Scripts\python.exe",
    [int]$Port = 51433,
    [string]$Engine = "",
    [string]$MssqlVersion = "2022-latest",
    [switch]$AcceptEula,
    [switch]$Down
)
if (-not $AcceptEula) {
    throw "SQL Server imajı lisans kabulü ister. Koşulları (https://go.microsoft.com/fwlink/?linkid=857698) okuyup kabul ediyorsanız -AcceptEula ile çalıştırın."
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

$name = "dwh-guard-mssql"
$seed = Join-Path $kit "seed_mssql.py"
& $Engine rm -f $name 2>$null | Out-Null
& $Engine run -d --name $name -p "127.0.0.1:${Port}:1433" --env-file $envFile -e ACCEPT_EULA=Y -e MSSQL_PID=Developer `
    "mcr.microsoft.com/mssql/server:$MssqlVersion"
if ($LASTEXITCODE -ne 0) { throw "SQL Server container'ı başlatılamadı" }
Write-Host "SQL Server'ın açılması bekleniyor (ilk açılış 20-60 sn sürebilir)..."

$env:PYTHONIOENCODING = "utf-8"
& $Python $seed localhost $Port --wait-only
if ($LASTEXITCODE -ne 0) { & $Engine logs --tail 50 $name; throw "SQL Server zamanında açılmadı" }

$env:MSSQL_TEST_HOST = "localhost"
$env:MSSQL_TEST_PORT = "$Port"
& $Python -m pytest -q -rA -s tests\test_mssql_integration.py
$code = $LASTEXITCODE

if ($Down) { & $Engine rm -f $name | Out-Null }
exit $code
