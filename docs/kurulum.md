# Kurulum

dwh-guard'ı müşteri ağına kurma, sürekli çalıştırma, güncelleme ve yedekleme. Kısa tanıtım: [README](../README.md).

- [Nereye kurulur?](#nereye-kurulur)
  - [Jump server: SSH tüneli](#jump-server-ssh-tüneli)
  - [Paketi kurma](#paketi-kurma)
  - [İnternetsiz makineye kurulum](#internetsiz-makineye-kurulum)
  - [Config'i doldurma](#configi-doldurma)
  - [Windows'ta arka planda çalıştırma](#windowsta-arka-planda-çalıştırma)
  - [Linux'ta arka planda çalıştırma (systemd)](#linuxta-arka-planda-çalıştırma-systemd)
- [Müşteri ortamına kurulum (kontrol listesi)](#müşteri-ortamına-kurulum-kontrol-listesi)
  - [Container ile kurulum](#container-ile-kurulum)
  - [Güncelleme ve yedekleme](#güncelleme-ve-yedekleme)
- [Gerçek bir DWH'a salt-okuma bağlantı (Trino/Iceberg örneği)](#gerçek-bir-dwha-salt-okuma-bağlantı-trinoiceberg-örneği)

## Nereye kurulur?

dwh-guard, **müşteri ağında veritabanına erişebilen makineye** kurulur. Danışmanın laptopundaki Claude Code, VPN üzerinden
yalnızca dwh-guard'a bağlanır. DB parolası sunucuda kalır; laptopta yalnızca danışmanın token'ı bulunur.

```
Laptop (Claude Code) ──VPN──► müşteri VM'i ya da jump server (dwh-guard :8765) ──► DWH
        └──internet──► Anthropic
```

| # | Durum | Çözüm |
|---|---|---|
| 1 | Müşteri ayrı bir VM verebiliyor | **Önerilen.** dwh-guard VM'e kurulur, VPN'den yalnızca TLS'li `:8765` açılır ([kontrol listesi](#müşteri-ortamına-kurulum-kontrol-listesi)) |
| 2 | DB'ye yalnızca jump server erişiyor, port açılabiliyor | dwh-guard jump server'a kurulur, gerisi 1 ile aynıdır |
| 3 | Port açılmıyor ama jump server'a SSH var | dwh-guard yalnızca `127.0.0.1`'i dinler, danışman [SSH tüneliyle](#jump-server-ssh-tüneli) bağlanır |
| 4 | Jump server'a yalnızca RDP ya da Citrix var | Laptoptaki ajan bağlanamaz: müşteriden `:8765` ya da SSH isteyin. Olmazsa oradaki tarayıcıdan [çalışma alanı](web-arayuzleri.md#danışman-çalışma-alanı-web) ajansız kullanılır. Claude Code'u oraya kurmak müşteri onayı ve internet çıkışı ister |
| 5 | Laptop VPN ile DB'ye doğrudan erişiyor | dwh-guard laptopta da çalışır ama **en zayıf seçenektir**: parola laptopta durur, ağ sınırı yoktur ve ajan dwh-guard'ı atlayabilir. Yalnızca geçici olarak ve kişisel veriyi okuyamayan bir DB kullanıcısıyla kullanın |
| 6 | Dışarıdan hiç bağlantı yok | Laptoptaki ajan kullanılamaz; müşteri içeride yalnızca çalışma alanını açabilir |

Her müşteri için ayrı dwh-guard, ayrı token ve ayrı proje klasörü (`.mcp.json`) kullanın.

**Kurulumdan önce müşteriyle netleştirin**

- **VPN interneti kesiyor mu?** Claude Code `api.anthropic.com`'a, girişte ayrıca `claude.ai`, `claude.com` ve
  `platform.claude.com`'a ulaşmalıdır. Güncel liste: [Claude Code ağ ayarları](https://code.claude.com/docs/en/network-config).
- **Danışmanın sunucudaki yetkisi.** Orada yöneticiyse ya da DB portuna da tünel açabiliyorsa dwh-guard'ı atlayabilir.
  dwh-guard'ı ayrı bir hizmet hesabıyla çalıştırın; danışman config'i ve parolayı okuyamasın.
- **Dışarı çıkan bilgi.** Ham satır çıkmaz, ama tablo ve kolon adları ile toplu sonuçlar Anthropic'e gider. Müşteri bunu yazılı
  olarak onaylamalıdır.
- **Claude nerede çalışır?** Laptoptaki CLI'da ya da Desktop'ın Code sekmesindeki **yerel** oturumda. claude.ai bağlayıcıları
  Anthropic üzerinden bağlandığı için VPN içindeki adrese ulaşamaz; bulut oturumunu da kullanmayın.

### Jump server: SSH tüneli

Sunucuda dwh-guard'ı `--transport http --host 127.0.0.1 --port 8765` ile başlatın. Trafiği SSH şifrelediği için `--ssl-*` gerekmez.
İstek tünelden `127.0.0.1:8765` adıyla gelir; bu ad config'te yoksa **421** ile reddedilir:

```yaml
http:
  allowed_hosts: ["127.0.0.1:8765"]     # laptoptaki yerel port; tünelde başka port kullanılıyorsa onu yazın
```

Danışman tüneli kendi laptopunda açar ve çalıştığı sürece açık tutar:

```powershell
ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L 8765:127.0.0.1:8765 danisman@jump-server
```

`.mcp.json` içindeki adres `http://127.0.0.1:8765/mcp`, `managed-settings.json` içindeki `serverUrl` ise `http://127.0.0.1:8765/*`
olur. Çalışma alanı aynı tünelden `http://127.0.0.1:8765/` adresinde açılır.

**Tünel yalnızca dwh-guard'a açılmalıdır.** Kısıtsız bir SSH hesabı aynı yolla DB portuna da ulaşır. Jump server yöneticisi danışman
hesaplarını sınırlar (Linux, `/etc/ssh/sshd_config`):

```
Match Group dwhguard-danisman
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:8765
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    ForceCommand /usr/sbin/nologin
```

- Son iki satır kabuğu kapatır ve gereklidir: kabuk açan kullanıcı yönlendirme kısıtını kendi aracıyla aşabilir. `ssh -N` kabuk
  istemediği için tünel çalışır.
- Bu ayar OpenSSH 10.2 (Linux) ile denendi: dwh-guard'a tünel açıldı; DB portuna yönlendirme, `-D`, `-R` ve kabuk reddedildi.
- Windows'taki OpenSSH sunucusunun belgesinde `PermitOpen` geçmez, `/usr/sbin/nologin` de yoktur. Orada kısıtı kendiniz sınayın: danışman
  hesabıyla DB portuna tünel açmayı deneyin, reddedilmelidir. Sınayamıyorsanız 2. yolu seçin.

### Paketi kurma

Python 3.11 ya da üstü gerekir. Depoyu sunucuya klonlayın (ya da ZIP olarak indirip açın) ve **depo klasöründe** çalıştırın. Köşeli ayraçta
yalnızca gereken sürücüler yazılır: `postgres`, `trino`, `mssql`, `oracle`. `keyring`, parolayı işletim sisteminin parola kasasından okur.

Windows:

```powershell
python -m venv C:\dwh-guard\venv
C:\dwh-guard\venv\Scripts\python.exe -m pip install ".[postgres,keyring]"
Copy-Item config.example.yaml C:\dwh-guard\config.yaml
```

Linux:

```bash
sudo python3 -m venv /opt/dwh-guard/venv
sudo /opt/dwh-guard/venv/bin/python -m pip install ".[postgres]"
sudo install -D -m 640 config.example.yaml /etc/dwh-guard/config.yaml
```

SQL Server için Microsoft ODBC sürücüsü ayrıca kurulur. Container kullanıyorsanız bu adımın yerine:
[Container ile kurulum](#container-ile-kurulum).

### İnternetsiz makineye kurulum

Paketleri internete açık, **aynı işletim sistemi ve aynı Python sürümü** olan bir makinede toplayın:

```powershell
python -m pip wheel --wheel-dir paketler ".[postgres,keyring]"      # depo klasöründe
```

`paketler` klasörünü ve `config.example.yaml` dosyasını sunucuya taşıyın, sanal ortamı sunucuda oluşturun (Linux'ta yol
`/opt/dwh-guard/venv/bin/python`):

```powershell
python -m venv C:\dwh-guard\venv
C:\dwh-guard\venv\Scripts\python.exe -m pip install --no-index --find-links paketler "dwh-guard-mcp[postgres,keyring]"
```

`--no-index` eksik paketi internette aramaz, hata verir.

Container kullanılıyorsa imaj dosya olarak taşınır: `docker save -o dwh-guard.tar dwh-guard-mcp`, sunucuda
`docker load -i dwh-guard.tar`.

### Config'i doldurma

`config.example.yaml` olduğu gibi çalışmaz; şunları kendi ortamınıza göre değiştirin:

| Ayar | Ne yazılır |
|---|---|
| `database.url`, `allowed_schemas`, `default_schema` | Müşterinin veritabanı ve ajanın göreceği şemalar |
| `database.session_init_sql` | Örnekteki iki satır PostgreSQL içindir; başka veritabanında değiştirin ya da silin |
| `http.allowed_hosts` | Danışmanın kullandığı adres, `.mcp.json`'dakiyle aynı ad ve port (ör. `dwh-guard.sirket.local:8765`). Farklıysa her istek **421** alır. Adreste port yazmıyorsa (443'teki bir ters vekil) burada da yazılmaz |
| `http.tokens` | Danışman başına bir satır. `python -m dwh_guard.access` token'ı ve config'e yazılacak `token_sha256` özetini üretir |
| `panel.tokens` | İzleme panelini kullanacaksanız ayrı bir token; `token_sha256` burada da geçerlidir |

Config'teki `${AD}` ifadeleri ortam değişkenidir ve hepsi tanımlı olmalıdır; biri eksikse sunucu `Ortam değişkeni tanımlı değil: AD`
hatasıyla durur. `panel` ve `admin` bölümlerindeki değişkenleri yalnızca o uygulamalar ister. Parola kasası ve `token_sha256`
kullanılırsa ortam değişkenine gerek kalmaz:

```yaml
database:
  url: postgresql+psycopg://dwh-db:5432/dwh          # kullanıcı ve parola yazılmaz
  credentials: {keyring_service: dwh-guard-satis, username: ai_readonly}
http:
  tokens:
    - {label: danisman-1, token_sha256: "<özet>"}
panel:
  tokens:
    - {label: musteri-bt, token_sha256: "<başka bir özet>"}
```

Masaüstü oturumu olmayan Linux sunucuda genellikle parola kasası yoktur; orada parola,
[yalnızca root'un okuduğu bir dosyadan](#linuxta-arka-planda-çalıştırma-systemd) verilir.

### Windows'ta arka planda çalıştırma

Windows'un Görev Zamanlayıcı'sı yeterlidir; ek bir hizmet aracı gerekmez. Aşağıdaki örnekte her şey `C:\dwh-guard` klasöründedir ve
hizmet hesabının adı `dwhguard`'dır; config, parola kasası ve `token_sha256` ile [doldurulmuştur](#configi-doldurma).
Hesap yönetici olmamalı, "Toplu iş olarak oturum aç" hakkı bulunmalıdır. Komutları yönetici PowerShell'inde çalıştırın.

1. Klasörü yalnızca sistem, yöneticiler ve hizmet hesabı okuyabilsin:
   ```powershell
   New-Item -ItemType Directory -Force C:\dwh-guard\logs
   icacls C:\dwh-guard /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "dwhguard:(OI)(CI)M"
   ```
2. DB parolasını **hizmet hesabının** parola kasasına yazın; kasa kullanıcıya özeldir. Kayıt adı config'teki `credentials.keyring_service` ile aynı olmalıdır:
   ```powershell
   runas /user:dwhguard "C:\dwh-guard\venv\Scripts\python.exe -m keyring set dwh-guard-satis ai_readonly"
   ```
3. Görevi kaydedin:
   ```powershell
   $hesap = Get-Credential dwhguard
   $komut = '/c ""C:\dwh-guard\venv\Scripts\python.exe" -m dwh_guard.server --config C:\dwh-guard\config.yaml --transport http --host 127.0.0.1 --port 8765 2>> C:\dwh-guard\logs\server.log"'
   $eylem = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $komut -WorkingDirectory 'C:\dwh-guard'
   $ayar = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1)
   Register-ScheduledTask -TaskName 'dwh-guard' -Action $eylem -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $ayar `
     -User $hesap.UserName -Password $hesap.GetNetworkCredential().Password
   Start-ScheduledTask -TaskName 'dwh-guard'
   ```
4. Denetleyin: `Invoke-RestMethod http://127.0.0.1:8765/health` yanıtı `ok` olmalıdır. Olmazsa neden `logs\server.log` dosyasındadır.

- **`-ExecutionTimeLimit` sıfır kalmalıdır.** Varsayılan sınır 72 saattir; yazılmazsa sunucu üç gün sonra kapanır.
- **Port açılacaksa** (1. ve 2. durum) komutta `--host 0.0.0.0 --ssl-certfile … --ssl-keyfile …` kullanın ve portu yalnızca danışmanın
  VPN segmentine açın:
  ```powershell
  New-NetFirewallRule -DisplayName 'dwh-guard' -Direction Inbound -Protocol TCP -LocalPort 8765 -RemoteAddress 192.0.2.0/24 -Action Allow   # kendi VPN segmentiniz
  ```
- **İzleme paneli** ayrı bir görevdir: aynı komutta modül `dwh_guard.panel`, port `8766` olur, `--transport http` yazılmaz.

### Linux'ta arka planda çalıştırma (systemd)

Container kullanmıyorsanız sunucuyu systemd ile çalıştırın. Paket `/opt/dwh-guard/venv`, config `/etc/dwh-guard/config.yaml` yolundadır.

1. Hizmet hesabını oluşturun. Config'i yalnızca root ve bu hesap, gizli değerlerin dosyasını yalnızca root okur:
   ```bash
   sudo useradd --system --shell /usr/sbin/nologin dwhguard
   sudo chown -R root:dwhguard /etc/dwh-guard && sudo chmod 750 /etc/dwh-guard && sudo chmod 640 /etc/dwh-guard/config.yaml
   sudo install -m 600 /dev/null /etc/dwh-guard/dwh-guard.env
   sudoedit /etc/dwh-guard/dwh-guard.env
   ```
   Dosyaya config'te geçen değişkenleri, değerleri **tek tırnak içinde** yazın (Docker'ın env dosyasında ise tırnak kullanılmaz):
   ```
   DWH_DB_PASSWORD='...'
   ```
   Config'te karşılığı: `url: postgresql+psycopg://ai_readonly:${DWH_DB_PASSWORD}@dwh-db:5432/dwh`.
2. `/etc/systemd/system/dwh-guard.service` dosyasını oluşturun:
   ```ini
   [Unit]
   Description=dwh-guard MCP sunucusu
   Wants=network-online.target
   After=network-online.target

   [Service]
   User=dwhguard
   EnvironmentFile=/etc/dwh-guard/dwh-guard.env
   Environment=DWH_GUARD_LOG_DIR=/var/log/dwh-guard
   ExecStart=/opt/dwh-guard/venv/bin/python -m dwh_guard.server --config /etc/dwh-guard/config.yaml --transport http --host 127.0.0.1 --port 8765
   LogsDirectory=dwh-guard
   LogsDirectoryMode=0750
   UMask=0077
   NoNewPrivileges=true
   ProtectSystem=strict
   ProtectHome=true
   PrivateTmp=true
   Restart=on-failure
   RestartSec=10

   [Install]
   WantedBy=multi-user.target
   ```
3. Başlatın ve denetleyin; yanıt `{"status": "ok"}` olmalıdır:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now dwh-guard
   curl --retry 10 --retry-connrefused http://127.0.0.1:8765/health
   ```

- Başlamazsa neden `sudo journalctl -u dwh-guard` çıktısındadır. Denetim kaydı `/var/log/dwh-guard` altına yazılır.
- **Port açılacaksa** `--host 0.0.0.0 --ssl-certfile … --ssl-keyfile …` kullanın; anahtarı `dwhguard` hesabı okuyabilmelidir. Portu
  firewall'da yalnızca danışmanın VPN segmentine açın.
- **İzleme paneli** ikinci bir birimdir: aynı dosyada modül `dwh_guard.panel`, port `8766` olur, `--transport http` yazılmaz.

## Müşteri ortamına kurulum (kontrol listesi)

**Müşteri tarafı**
1. dwh-guard için bir VM ya da container açın. Bu makine DB'ye erişebilmeli. VM yoksa ya da port açılamıyorsa: [Nereye kurulur?](#nereye-kurulur)
2. DB kullanıcısı `ai_readonly` olmalı: yalnızca `SELECT` yetkisi, yalnızca izinli şemalar. Mümkünse PII kolonlarına yetki vermeyin ya da maskeli view'lar üzerinden çalışın.
3. [Paketi kurun](#paketi-kurma) ve [config'i doldurun](#configi-doldurma): `http.allowed_hosts` danışmanın kullandığı adres olmalı, `${…}` değişkenlerinin hepsi tanımlanmalı. Her danışmana ayrı token verin; etiketi denetim kaydında görünür. Süre ve bağlantı yetkisi: [Birden çok veritabanı ve danışman erişimleri](web-arayuzleri.md#birden-çok-veritabanı-ve-danışman-erişimleri).
   Config hatalıysa sunucu ve panel başlamaz: tanınmayan ya da iki kez yazılmış anahtar, liste olması gereken yerde düz metin, boş `allowed_schemas` ve hiç PII kuralı olmaması hatadır. Bilinçli istisnalar açıkça yazılır: `database.allow_all_schemas: true`, `pii.allow_no_pii_rules: true`. Token'da `allowed_schemas: []` hiçbir şemaya izin vermez.
4. Sunucuyu başlatın: `python -m dwh_guard.server --config config.yaml --transport http --host 0.0.0.0 --port 8765 --ssl-certfile … --ssl-keyfile …` (ya da TLS'i bir reverse proxy üstlenir). Sürekli çalışması için: [Windows](#windowsta-arka-planda-çalıştırma), [Linux](#linuxta-arka-planda-çalıştırma-systemd) ya da [container](#container-ile-kurulum).
5. Firewall: danışmanın VPN segmenti yalnızca `:8765` portuna erişebilmeli; **DB portları kapalı** olmalı.
6. `session_init_sql` ile salt-okunur işlem ve sorgu zaman aşımını ayarlayın (PostgreSQL örneği config'te).

**Danışman tarafı**
1. Proje klasörüne `claude-config/mcp.example.json` dosyasını `.mcp.json` adıyla koyun, içindeki `url`'yi sunucunun adresiyle değiştirin ve `DWH_GUARD_TOKEN` ortam değişkenini tanımlayın.
2. Müşteri işine ayrılmış makinede ya da VM'de `claude-config/managed-settings.example.json` dosyasını `C:\Program Files\ClaudeCode\managed-settings.json` olarak dağıtın (Intune/GPO). İçindeki `serverUrl` de aynı adres olmalıdır; farklıysa Claude Code bağlantıya izin vermez.
   - `allowManagedMcpServersOnly` makinedeki **diğer tüm MCP sunucularını** kapatır. Bu yüzden bu ayar, müşteri işine ayrılmış bir makine ya da VM için uygundur.
   - Alternatif: Team planında Owner rolü, aynı ayarları claude.ai'den "server-managed settings" olarak verebilir. Ancak bir LLM gateway (`ANTHROPIC_BASE_URL`) kullanılıyorsa bu ayarlar uygulanmaz; o durumda dosya yöntemini kullanın.
3. Hook'ları kurun: `claude-config/hooks/redact_mcp_output.py`, `claude-config/hooks/check_user_prompt.py` ve `dwh_guard/masking.py` dosyalarını aynı klasöre kopyalayın (`C:\ProgramData\ClaudeCode\hooks\`). Türkçe NER katmanı için `dwh_guard/ner_tr.py` dosyasını da kopyalayıp `DWH_GUARD_NER=tr` tanımlayın. Üretim ortamında `DWH_HOOK_DEBUG` ortam değişkenini **kapalı** tutun. Anonimleştirme aracını kullanacak danışmanlar için `DWH_GUARD_REDACT_HINT=1` tanımlanabilir.
   Kurulumu her makinede deneyin. İlk komut `2`, ikincisi `[MASKED:TCKN]` içeren bir çıktı vermelidir:
   ```powershell
   '{"prompt":"tckn=10000000146"}' | python C:\ProgramData\ClaudeCode\hooks\check_user_prompt.py; $LASTEXITCODE
   '{"tool_name":"mcp__x__y","tool_response":"tckn=10000000146"}' | python C:\ProgramData\ClaudeCode\hooks\redact_mcp_output.py
   ```
   Ajan için iş akışı rehberini (skill) de kurun: `claude-config/skills/dwh-guard` klasörünü
   `%USERPROFILE%\.claude\skills\dwh-guard` (tüm projeler) ya da müşteri projesinin `.claude\skills\dwh-guard`
   klasörüne kopyalayın. Skill veri kalitesi SQL kalıplarını ve danışmana SQL verirken uyulacak kuralları
   içerir; **yönlendirir, zorlamaz** — asıl koruma dwh-guard, hook'lar ve DB yetkileridir.
4. Müşteri işinde Desktop'ın **sohbet** ekranını değil, **Code** sekmesini ya da CLI'ı kullanın. Hook ve izin kuralları yalnızca Claude Code'da çalışır.
5. Container dağıtımı için kök dizindeki `Dockerfile` ve `/health` ucu kullanılabilir (`GET /health` -> `{"status": "ok"}`).

### Container ile kurulum

```bash
docker build -t dwh-guard-mcp .          # ya da podman; yalnızca gereken sürücü: --build-arg EXTRAS=postgres

docker run -d --name dwh-guard --restart unless-stopped -p 8765:8765 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --env-file /etc/dwh-guard/dwh-guard.env \
  -v /etc/dwh-guard/config.yaml:/etc/dwh-guard/config.yaml:ro \
  -v /etc/dwh-guard/tls:/etc/dwh-guard/tls:ro \
  -v dwh-guard-logs:/var/log/dwh-guard \
  dwh-guard-mcp --config /etc/dwh-guard/config.yaml --transport http --host 0.0.0.0 --port 8765 \
  --ssl-certfile /etc/dwh-guard/tls/tls.crt --ssl-keyfile /etc/dwh-guard/tls/tls.key

docker inspect -f '{{.State.Health.Status}}' dwh-guard      # healthy
docker exec dwh-guard ls /var/log/dwh-guard/logs            # audit.jsonl (ilk çağrıdan sonra)
```

- **Sürücüler:** İmajda PostgreSQL, Trino ve Oracle (thin kip) sürücüleri vardır. SQL Server için Microsoft ODBC
  sürücüsü gerekir; bu imajdan türeteceğiniz bir imajda ODBC Driver 18'i ve `pyodbc`'yi kurun. Kurulum Microsoft
  lisansının kabulünü ister, bu yüzden hazır gelmez.
- **Denetim kaydı:** Config'teki göreli yollar (`logs/audit.jsonl`) imajda `/var/log/dwh-guard` altına yazılır
  (`DWH_GUARD_LOG_DIR`). Buraya volume bağlamazsanız kayıt container ile birlikte silinir. Volume yerine klasör
  bağlarsanız klasörü uid `10001`'e verin.
- **Sertifika anahtarı** uid `10001` tarafından okunabilmelidir. TLS'i reverse proxy üstleniyorsa `--ssl-*`
  seçeneklerini ve `tls` bağlamasını çıkarın; sağlık kontrolü ikisinde de çalışır.
- **Env dosyası:** `DWH_DB_URL`, `DWH_GUARD_TOKEN_1` gibi değerleri tırnaksız yazın; dosyayı yalnızca yönetici okuyabilsin.
- **Port:** Container içindeki portu değiştirirseniz sağlık kontrolüne de verin:
  `--health-cmd "python -m dwh_guard.healthcheck 9000"`. Kontrol `/health`'e bakar, veritabanı bağlantısını sınamaz.

### Güncelleme ve yedekleme

**Yedeklenecekler** (gizli bilgi içerebilir; yedeği de yalnızca yöneticiler okuyabilsin):

| Dosya | İçerik |
|---|---|
| `config.yaml`, varsa `connections.json` | Ayarlar, bağlantılar, erişimler |
| `audit.jsonl` ve döndürülmüş kopyaları, `admin_audit.jsonl`, `panel_audit.jsonl` | Denetim kaydı |
| `findings.jsonl` | Bulgu defteri; kaybolursa önceki ölçümlerle karşılaştırma yapılamaz |
| `dwh-guard.env`, TLS sertifikası ve anahtarı | Varsa |

Parola kasası dosya olarak yedeklenmez; yeni makinede parolayı yeniden kaydedin.

**Güncelleme:** önce çalışan sürümü not edin (`git rev-parse HEAD`), depoyu güncelleyin (`git pull`), sonra depo klasöründe:

Windows (yönetici PowerShell'i):

```powershell
Stop-ScheduledTask -TaskName 'dwh-guard'
New-Item -ItemType Directory -Force C:\dwh-guard\yedek
Compress-Archive -Path C:\dwh-guard\*.yaml, C:\dwh-guard\*.json, C:\dwh-guard\logs -DestinationPath "C:\dwh-guard\yedek\$(Get-Date -Format yyyyMMdd-HHmm).zip"
C:\dwh-guard\venv\Scripts\python.exe -m pip install ".[postgres,keyring]"
Start-ScheduledTask -TaskName 'dwh-guard'
```

Linux:

```bash
sudo systemctl stop dwh-guard
sudo sh -c 'umask 077; tar -czf /root/dwh-guard-$(date +%Y%m%d-%H%M).tgz /etc/dwh-guard /var/log/dwh-guard'
sudo /opt/dwh-guard/venv/bin/python -m pip install ".[postgres]"
sudo systemctl start dwh-guard
```

- **İnternetsiz makinede** `paketler` klasörünü yeniden üretin ve kurulum komutuna `--force-reinstall` ekleyin. Sürüm numarası
  değişmemişse pip paketi "zaten kurulu" sayar ve eski kod kalır.
- **Container'da** imajı yeniden oluşturun, container'ı silip aynı `docker run` komutuyla başlatın. Kayıtlar volume'da kalır.
- **Sonra denetleyin:** `/health` yanıtı ve ajandan bir `list_schemas` çağrısı. Sunucu başlamazsa neden log'dadır; yeni sürüm config'te
  tanımadığı bir anahtarı kabul etmez.
- **Danışman makineleri:** hook'lar (`masking.py` ve varsa `ner_tr.py` dahil) ve skill kopyadır, sunucuyla birlikte güncellenmez. Yeniden
  kopyalayıp [kurulum denemesini](#müşteri-ortamına-kurulum-kontrol-listesi) tekrarlayın.
- **Geri dönüş:** not ettiğiniz sürüme geçip (`git checkout <sürüm>`) aynı kurulum komutunu çalıştırın.
- `config.yaml` ya da TLS sertifikası değişince de sunucuyu yeniden başlatın; `connections.json` için gerekmez.

## Gerçek bir DWH'a salt-okuma bağlantı (Trino/Iceberg örneği)

Şablon: `config.keyring.example.yaml`; keşif betiği: `dwh_kesif.py`. Parola dosyaya ya da ortam
değişkenine yazılmaz; Windows Kimlik Bilgisi Yöneticisi'nden (keyring) çalışma anında okunur.
Doldurulmuş `config.<musteri>.yaml` dosyaları `.gitignore` ile depoya girmez.

1. Sürücü ve keyring: `.\.venv\Scripts\python.exe -m pip install "trino[sqlalchemy]" keyring`
2. Kimlik bilgisini **kendi terminalinizde** kaydedin (parola ekrana yazılmaz):
   ```powershell
   .\.venv\Scripts\python.exe -c "import keyring, getpass; keyring.set_password('dwh-trino', input('kullanici: '), getpass.getpass())"
   ```
3. Config'te URL'de kullanıcı/parola yok; `credentials.keyring_service: dwh-trino` yeterli.
   Kayıtta tek kullanıcı varsa adı da keyring'den gelir (`credentials.username` ile sabitlenebilir).
4. VPN bağlıyken keşif (yalnızca metadata, veri sorgusu çalışmaz):
   ```powershell
   $env:PYTHONWARNINGS="ignore"; .\.venv\Scripts\python.exe dwh_kesif.py --config config.musteri.yaml
   ```
   `--tablo <ad>` tek tablonun kolonlarını, `--profil <ad> [--kolon <k>]` profil sorgusunu
   (COUNT/uzunluk) **açıkça istendiğinde** çalıştırır. `--pii-oner` regex'in kaçırdığı şüpheli
   kolonlar için gerekçeli bir `pii.columns` taslağı üretir (bkz. [PII kolon önerisi](yardimci-araclar.md#pii-kolon-önerisi-ve-türkçe-ner-isteğe-bağlı)).

`verify: false` yalnızca kümede kendinden imzalı sertifika varsa kullanılmalı; mümkünse kurum CA
dosyasını `verify: C:\path\ca.pem` olarak verin.

**Gerçek bir Türkçe DWH'ta keşiften çıkan dersler (Trino/Iceberg, yalnızca metadata):**

- Türkçe DWH'larda neredeyse her boyutta `*_adi` var (`ay_adi`, `malzeme_adi`, `istasyon_adi`).
  Genel `ad|adi` deseni yüzlerce yanlış pozitif üretir. Ad kolonları yalnızca kişi önekiyle
  (`personel_`, `kullanici_`, `musteri_`, `yolcu_`, `cocuk_` …) PII sayılıyor.
- Genel desenlerin kaçırdığı tanımlayıcılar: `sicil`, `pnr`, `mifare_kodu`, `kart_uid`, `plaka`.
  KVKK md.6 özel nitelikli veriler (`engellilik`, `sendika`, `kan_grubu` …) ayrı desende.
- Kurumsal e-posta/adres kolonları da işaretlenir; bu bilinçli olarak tutucu bir seçimdir. Adından
  anlaşılmayan kolonlar (ör. kişi adı tutan `yaratan_kullanici`) `pii.columns` listesine elle eklenir;
  `dwh_kesif.py --pii-oner` bu liste için gerekçeli bir taslak çıkarır.
