"""İzleme panelinin iki özeti: "İlgilenmeniz gerekenler" ve salt okunur "Koruma durumu".

Koruma durumu config DOSYASINDAN okunur; panel MCP sunucusuna ve veritabanına bağlanmaz. Token'lardan yalnızca etiket ve
şema listesi alınır, değer hiçbir biçimde (özet, uzunluk, son hane) gösterilmez.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import fields
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .config import ALL_SCHEMAS, _expand, _list, managed_path, read_config
from .managed import ENGINES, ManagedFile
from .masking import mask_text
from .risk import RiskConfig

OK, WARN, UNKNOWN = "uygun", "dikkat", "bilinmiyor"
RECOMMENDED_MIN_ROWS = 5
_FAILED_LOGIN_NOTICE = 3          # bundan az yanlış parola denemesi öne çıkarılmaz
_MAX_ITEMS = 10
_READ_ERRORS = (OSError, ValueError, TypeError, AttributeError, yaml.YAMLError)     # panel açıkken bozulan config

_RISK_TEXT = {
    "literal_variants": ("{c} aynı sorguyu değerleri değiştirerek {n} kez denedi",
                         "Bu, tek bir kişinin değerini daraltarak bulma girişimi olabilir."),
    "rejections": ("{c} kısa sürede {n} kez reddedildi",
                   "Kurallar deneme yanılmayla aşılmaya çalışılıyor olabilir."),
    "filtered_checks": ("{c} aynı tabloya {n} filtreli kontrol çalıştırdı",
                        "Filtreler daraltılarak tek bir kayda ulaşılmaya çalışılıyor olabilir."),
    "k_anonymity_hits": ("{c} küçük grup sınırına {n} kez takıldı",
                         "Az sayıda kişiyi kapsayan toplamlar isteniyor."),
}


# ---------------------------------------------------------------- koruma durumu
def _section(raw: dict, name: str) -> dict:
    """Bölümün ${VAR} ifadeleri açılmış hâli. Panel sürecinde tanımlı olmayan değişken paneli düşürmez."""
    out = {}
    section = raw.get(name)
    for k, v in (section if isinstance(section, dict) else {}).items():
        try:
            out[k] = _expand(v)
        except ValueError:
            pass
    return out


def _int(section: dict, key: str, default: int) -> int | None:
    try:
        return int(section.get(key, default))
    except (TypeError, ValueError):
        return None


def managed_data(raw: dict, config_path: str | Path) -> dict | None:
    """Yönetim uygulamasının dosyası: kapalıysa None. Okunamıyorsa hata yükselir."""
    admin = _section(raw, "admin")
    path = managed_path(admin, Path(config_path).resolve().parent)
    return None if path is None else ManagedFile(path, str(admin.get("sqlite_dir") or "")).read()


def managed_dialects(config_path: str | Path) -> dict[str, str]:
    """Yönetimden eklenen bağlantıların lehçeleri; panel SQL'deki değerleri bunlarla gizler."""
    try:
        data = managed_data(read_config(config_path), config_path)
        return {c["name"]: ENGINES[c["type"]].dialect for c in (data or {}).get("connections", [])}
    except _READ_ERRORS:
        return {}


def protection_rows(config_path: str | Path) -> tuple[list[dict], str]:
    """(ayar satırları, dosyanın son değişiklik zamanı). Config okunamazsa satır yok, ikincisi nedenidir."""
    path = Path(config_path) if config_path else None
    try:
        raw = read_config(path)
        changed = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(timespec="seconds")
    except _READ_ERRORS:
        return [], "Config okunamadı; koruma ayarları gösterilemiyor."
    lim, aud = _section(raw, "limits"), _section(raw, "audit")
    rows: list[dict] = []

    def add(name: str, value: str, ok: bool | None, meaning: str, warning: str = "") -> None:
        rows.append({"ad": name, "deger": mask_text(value)[0], "durum": UNKNOWN if ok is None else OK if ok else WARN,
                     "anlam": meaning, "uyari": "" if ok else warning})

    n = _int(lim, "run_check_min_rows", 0)
    add("Küçük grup koruması", f"run_check_min_rows = {n}", None if n is None else n >= RECOMMENDED_MIN_ROWS,
        f"Toplamlar en az {n} kayıttan hesaplanır." if n and n >= RECOMMENDED_MIN_ROWS else
        f"Tek kişiye daraltılmış toplam dönebilir. Önerilen: {RECOMMENDED_MIN_ROWS}",
        "Küçük grup koruması zayıf" if n else "Küçük grup koruması kapalı")

    try:
        risk = RiskConfig.from_dict({k: v for k, v in _section(raw, "risk").items()
                                     if k in {f.name for f in fields(RiskConfig)}})
    except (ValueError, TypeError):
        risk = None
    if risk is None:
        add("Risk davranışı", "okunamadı", None, "risk bölümü çözümlenemedi.")
    elif not risk.enabled:
        add("Risk davranışı", "enabled = false", False, "Şüpheli sorgu dizileri izlenmez. Önerilen: throttle",
            "Risk izleme kapalı")
    elif risk.action == "warn":
        add("Risk davranışı", "action = warn", False, "Şüpheli sorgu uyarı yazar ama durdurulmaz. Önerilen: throttle",
            "Şüpheli sorgular durdurulmuyor")
    else:
        add("Risk davranışı", "action = throttle", True,
            f"Şüpheli danışmanın veri araçları {risk.cooldown_s} saniye durdurulur.")

    k = _int(lim, "k_anonymity", 5)
    add("Dağılımda gizleme", f"k_anonymity = {k}", None if k is None else k >= 5,
        f"{k} satırdan küçük gruplar gizlenir." + ("" if k and k >= 5 else " Önerilen: 5"), "Dağılımda gizleme zayıf")

    def add_schemas(db: dict, suffix: str = "") -> None:
        schemas = _safe_list(db, "allowed_schemas")
        if not schemas:
            return add("İzinli şemalar" + suffix, "sınırsız" if db.get("allow_all_schemas") is True else "yazılmamış", False,
                       "DB kullanıcısının gördüğü her şema açıktır.", "Şema sınırı yok" + suffix)
        add("İzinli şemalar" + suffix, ", ".join(schemas), True,
            "Danışman yalnızca bu şemayı görür." if len(schemas) == 1 else "Danışman yalnızca bu şemaları görür.")

    def add_pii(*sections: dict, suffix: str = "") -> None:
        patterns, columns = (sum(len(_safe_list(s, k)) for s in sections) for k in ("column_patterns", "columns"))
        add("Kişisel veri kuralları" + suffix, f"{patterns} desen, {columns} kolon", bool(patterns or columns),
            "Kolon adına göre çalışır." if patterns or columns else "Hiçbir kolon kişisel veri sayılmaz.",
            "Kişisel veri kuralı yok" + suffix)

    pii, connections = _section(raw, "pii"), raw.get("connections")
    if connections is None:
        add_schemas(_section(raw, "database"))
        add_pii(pii)
    for c in connections or []:
        suffix = f" ({c.get('name')})"
        add_schemas(_section(c, "database"), suffix)
        add_pii(pii, _section(c, "pii"), suffix=suffix)
    try:
        managed = managed_data(raw, path)
    except _READ_ERRORS:
        managed = None
        add("Yönetim uygulaması", "dosya okunamadı", False, "Yönetimden eklenen bağlantı ve erişimler kapalıdır.",
            "Yönetim uygulamasının bağlantı dosyası okunamıyor")
    else:
        add("Yönetim uygulaması", "kapalı" if managed is None else "açık", True,
            "Bağlantı ve erişimler yalnızca config dosyasından değişir." if managed is None else
            "Bağlantı ve erişimler sunucunun kendisinden, ayrı girişle değiştirilebilir; koruma ayarları değiştirilemez.")
    own = {str(c.get("name")).strip().lower() for c in connections or []}
    for c in (managed or {}).get("connections", []):
        if c["name"] not in own:
            add_schemas({"allowed_schemas": c["schemas"]}, f" ({c['name']})")
            add_pii(pii, {"columns": c["pii_columns"]}, suffix=f" ({c['name']})")

    web = str(_section(raw, "workspace").get("enabled", False)).strip().lower() == "true"
    add("Çalışma alanı", "açık" if web else "kapalı", True,
        "Danışmanlar kendi token'larıyla tarayıcıdan da girebilir; aynı kurallar uygulanır." if web
        else "Danışmanlar yalnızca yapay zekâ ajanıyla erişir.")

    size, backups = _int(aud, "max_bytes", 10 * 1024 * 1024), _int(aud, "backup_count", 5)
    if size is None or backups is None:
        add("Denetim kaydı", "okunamadı", None, "audit bölümü çözümlenemedi.")
    elif size <= 0:
        add("Denetim kaydı", "sınırsız", True, "Döndürülmez; disk alanını izleyin.")
    else:
        shown = f"{size / 1048576:.0f} MB" if size >= 1048576 else f"{size} bayt"
        add("Denetim kaydı", f"{shown}, {backups} yedek", backups > 0,
            "Dolunca döndürülür, en eskisi silinir." if backups else "Dolunca bütün geçmiş silinir. Önerilen: 5 yedek",
            "Denetim kaydının yedeği yok")
    return rows, changed


def _safe_list(section: dict, key: str) -> list[str]:
    try:
        return _list(section, key, "")
    except ValueError:
        return []


def access_rows(config_path: str | Path, events: list[dict]) -> list[dict]:
    """Danışman etiketi, şeması ve son çağrısı. Başarısız girişte token tanınmadığı için kimin denediği bilinemez."""
    try:
        raw = read_config(config_path)
        tokens = (raw.get("http") or {}).get("tokens") or []
    except _READ_ERRORS:
        return []
    try:
        tokens = [*tokens, *((managed_data(raw, config_path) or {}).get("access", []))]
    except _READ_ERRORS:
        pass                                    # "Yönetim uygulaması" satırı söyler
    last = {e["client"]: e["ts"] for e in events if e["event"] == "tool_call"}
    rows = []
    for item in tokens:
        if not isinstance(item, dict):
            continue
        try:
            label = str(_expand(item.get("label", "anonim")))
        except ValueError:
            label = "?"
        label = mask_text(label[:128])[0]
        grants = item.get("connections") if isinstance(item.get("connections"), dict) else None
        expires = str(item.get("expires") or "")[:10]
        rows.append({"danisman": label, "son": last.get(label), "bitis": mask_text(expires)[0] or None,
                     "doldu": bool(expires) and expires < date.today().isoformat(), "semalar":
                     [mask_text(s)[0] for s in _safe_list(item, "allowed_schemas")] if "allowed_schemas" in item else None,
                     "baglantilar": None if grants is None else [
                         {"ad": mask_text(str(n)[:40])[0], "semalar": None if s == ALL_SCHEMAS else
                          [mask_text(x)[0] for x in _safe_list(grants, n)]} for n, s in grants.items()]})
    return rows


# ---------------------------------------------------------------- ilgilenmeniz gerekenler
def attention(events: list[dict], protection: list[dict], unreadable: int = 0) -> list[dict]:
    """Aralıktaki TEMİZLENMİŞ olaylardan ve koruma ayarlarından çıkan, bakılması gereken maddeler."""
    items: list[dict] = []

    def add(kind: str, title: str, detail: str, **link: Any) -> None:
        items.append({"tur": kind, "baslik": title, "aciklama": detail, "baglanti": link or None})

    worst: dict[tuple, dict] = {}
    for e in events:
        if e["event"] == "risk_alert":
            key = (e["client"], e["signal"])
            if key not in worst or (e["count"] or 0) >= (worst[key]["count"] or 0):
                worst[key] = e
    for (client, signal), e in sorted(worst.items(), key=lambda x: x[1]["ts"], reverse=True)[:_MAX_ITEMS]:
        title, detail = _RISK_TEXT.get(signal, ("{c} için risk uyarısı", ""))
        extra = f" Eşik {e['threshold']}." if e.get("threshold") else ""
        if e.get("action") == "throttle":
            extra += f" Veri araçları {e['cooldown_s']} saniye durduruldu." if e.get("cooldown_s") else ""
        add("risk", title.format(c=client, n=e["count"] or "çok"), (detail + extra).strip(),
            sayfa="/olaylar", durum="risk", danisman=client)

    failed, limited = Counter(), Counter()
    for e in events:
        if e["event"].endswith("auth_failed"):
            failed[e["remote"]] += 1
        elif e["event"].endswith("rate_limited"):
            limited[e["remote"]] += 1
    for ip in sorted(set(failed) | set(limited), key=lambda i: -(failed[i] + limited[i]))[:_MAX_ITEMS]:
        if failed[ip] >= _FAILED_LOGIN_NOTICE or limited[ip]:
            add("giris", f"{ip} adresinden {failed[ip]} başarısız giriş",
                f"Adres geçici olarak engellendi; {limited[ip]} istek geri çevrildi." if limited[ip]
                else "Yanlış token girilmiş ya da token tahmin edilmeye çalışılmış olabilir.",
                sayfa="/olaylar", durum="auth")
    for row in protection:
        if row["durum"] == WARN:
            add("ayar", row["uyari"], f"{row['deger']}. {row['anlam']}", sayfa="/koruma")
    if unreadable:
        add("kayit", f"Denetim kaydında {unreadable} satır okunamadı",
            "Dosya elle değiştirilmiş ya da yazma yarıda kalmış olabilir.")
    return items
