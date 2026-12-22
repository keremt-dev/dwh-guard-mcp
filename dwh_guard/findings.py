"""DQ bulgu defteri: ajanın oturumlar arası hafızası.

Danışman ve ajan aynı veri kalitesi kontrolünü günler sonra yeniden çalıştırdığında önceki sonucu
hatırlamak ister ("tekrar eden TCKN 10'du, şimdi 7"). Bu hafıza sunucu tarafında, müşteri ağında
tutulur ve yalnızca sunucunun KENDİ doğruladığı veriyi içerir:

  * Kayıt ajanın yazdığı serbest metinle değil, `run_check(..., record_as="ad")` ile oluşur: saklanan
    sonuç guard'dan geçmiş, maskelenmiş tek satırlık toplu sonuçtur.
  * SQL, literal'leri `?` ile değiştirilerek saklanır (panelle aynı `redact_sql`).
  * Bulgu adı yalnızca harf, rakam, boşluk, `_ . -` içerebilir ve maskelenir.
  * Çoklu kurulumda her kayıt bağlantısının adını taşır; bir bağlantıdan okurken diğerininkiler görünmez.
  * Okurken token'ın izinli şemaları dışındaki tablolara ait bulgular gösterilmez; "önceki" sonuç da yalnızca
    görünen kayıtlar arasından seçilir.

Depolama: JSONL (`findings.path`, varsayılan denetim kaydının yanında `findings.jsonl`).
"""
from __future__ import annotations

import copy
import json
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .masking import mask_text
from .redact import redact_sql

ALL_CONNECTIONS = object()            # izleme paneli: bütün bağlantıların bulguları
_NAME = re.compile(r"[^\w .\-]", re.UNICODE)
MAX_NAME = 80


def clean_name(name: str) -> str:
    """Bulgu adını güvenli bir etikete indirger; boş kalırsa ValueError."""
    s = _NAME.sub("", str(name or "")).strip()[:MAX_NAME]
    s, _ = mask_text(s)
    if not s:
        raise ValueError("record_as boş ya da geçersiz: harf, rakam, boşluk, _ . - kullanın.")
    return s


def _numeric_delta(prev: dict, cur: dict) -> dict:
    """Aynı anahtardaki sayısal sonuçların farkı (bool hariç)."""
    out = {}
    for k, v in cur.items():
        p = prev.get(k)
        if isinstance(v, (int, float)) and isinstance(p, (int, float)) \
                and not isinstance(v, bool) and not isinstance(p, bool):
            out[k] = round(v - p, 6)
    return out


_LETTERS = str.maketrans("0123456789abcdef", "abcdefghijklmnop")


def _new_id() -> str:
    """Yalnızca harf: rakamlı kimlik binde bir telefon ya da TCKN'ye benzer ve çıkışta maskelenirdi."""
    return uuid.uuid4().hex[:12].translate(_LETTERS)


class FindingStore:
    def __init__(self, path: str | Path, max_records: int = 5000, create_dir: bool = True):
        self.path = Path(path)
        if create_dir:                       # panel salt okur: klasör oluşturmaz
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_records = max(1, int(max_records))
        self.connection: Any = None          # yalnızca bu bağlantının bulguları (None = tek bağlantılı kurulum)
        self._lock = threading.Lock()

    def scoped(self, connection: Any) -> "FindingStore":
        """Aynı dosyanın yalnızca bir bağlantıya ait görünümü: aynı adlı şema başka bağlantıda da olabilir."""
        view = copy.copy(self)               # kilit ortaktır
        view.connection = connection
        return view

    def _read(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(rec, dict) and rec.get("ad") and (
                        self.connection is ALL_CONNECTIONS or rec.get("baglanti") == self.connection):
                    out.append(rec)
        return out[-self.max_records:]

    def add(self, *, name: str, sql: str, dialect: str | None, tables: list[str], result: dict,
            client: str, purpose: str = "") -> dict:
        sql_red, _ = redact_sql(sql, dialect)
        purpose_red, _ = mask_text(str(purpose or "")[:300])
        rec = {
            "id": _new_id(),
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ad": clean_name(name),
            "tablolar": sorted({t.lower() for t in tables}),
            "sonuc": result,
            "sql": sql_red,
            "amac": purpose_red,
            "client": client,
            **({"baglanti": self.connection} if self.connection else {}),
        }
        line = json.dumps(rec, ensure_ascii=False, default=str)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        return rec

    def history(self, allowed_schemas: list[str] | None = None) -> list[dict]:
        """Aynı ad ve aynı tabloların bütün ölçümleri (eskiden yeniye); en son ölçülen bulgu önce."""
        groups: dict[tuple, dict] = {}
        for r in self._visible(allowed_schemas):
            key = (r["ad"], tuple(r.get("tablolar") or ()), r.get("baglanti"))
            g = groups.pop(key, None) or {"ad": key[0], "tablolar": list(key[1]), "baglanti": key[2], "olcumler": []}
            g["olcumler"].append(r)
            groups[key] = g                       # sona taşı: sıra son ölçüme göre
        return list(reversed(groups.values()))

    def _visible(self, allowed_schemas: list[str] | None) -> list[dict]:
        """Eskiden yeniye, yalnızca bütün tabloları izinli şemalarda olan kayıtlar (None = kısıt yok)."""
        if allowed_schemas is None:
            return self._read()
        allowed = {s.lower() for s in allowed_schemas}
        return [r for r in self._read() if isinstance(r.get("tablolar"), list) and all(
            "." in str(t) and str(t).split(".")[0] in allowed for t in r["tablolar"])]

    def list(self, *, name: str | None = None, table: str | None = None,
             allowed_schemas: list[str] | None = None, limit: int = 20) -> dict:
        """En yeni önce. Her bulguya aynı ad ve aynı tabloların bir önceki kaydıyla sayısal fark eklenir."""
        prev_by_key: dict[tuple, dict] = {}
        enriched = []
        # Yetki süzgeci önce: aksi halde yetki dışı şemadaki aynı adlı kaydın sonucu "onceki" içinde döner (#58).
        for r in self._visible(allowed_schemas):              # eskiden yeniye: önceki kayıt bilinir
            key = (r["ad"], tuple(r.get("tablolar") or ()))  # farklı tabloların farkı anlamsızdır
            p = prev_by_key.get(key)
            item = dict(r)
            if p is not None:
                item["onceki"] = {"ts": p["ts"], "sonuc": p.get("sonuc", {})}
                item["degisim"] = _numeric_delta(p.get("sonuc", {}), r.get("sonuc", {}))
            prev_by_key[key] = r
            enriched.append(item)

        nm = name.strip().lower() if name else None
        tb = table.strip().lower() if table else None
        sel = [r for r in reversed(enriched)
               if (nm is None or nm in r["ad"].lower())
               and (tb is None or any(t == tb or t.endswith("." + tb) for t in r.get("tablolar") or []))]
        limit = max(1, min(int(limit), 200))
        return {"bulgular": sel[:limit], "toplam": len(sel), "kesildi": len(sel) > limit}
