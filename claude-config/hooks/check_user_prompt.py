"""Claude Code UserPromptSubmit hook'u: kullanıcı istemi modele gitmeden önce PII/secret tarar.

Danışman yanlışlıkla gerçek müşteri verisini (TCKN, IBAN, e-posta, telefon, kart no, VKN,
DB bağlantı dizesi / API anahtarı) sohbete yapıştırırsa gönderimi exit(2) ile engeller.

Kurulum: bu dosyayı ve dwh_guard/masking.py dosyasını AYNI klasöre kopyalayın
(ör. C:\\ProgramData\\ClaudeCode\\hooks\\). Yalnızca standart kütüphane kullanır.
Kapalı başarısızlık (fail-closed): modülün yüklenmesi dahil HER hatada gönderimi engeller (çıkış 2). Claude Code
0 ve 2 dışındaki çıkış kodlarını engelleyici saymaz; bu yüzden hiçbir yol 1 ile bitmez (#63). Python'un
bulunamaması ve zaman aşımı betiğin içinden yakalanamaz; hook tanımında "onFailure": "block" kullanın.
İsteme eklenen dosya ve resimlerin içeriği hook'a gelmez, taranmaz.

İsteğe bağlı Türkçe NER (issue #15): DWH_GUARD_NER=tr ortam değişkeni ile serbest metindeki
ad-soyad, açık adres ve kişiyle birlikte geçen özel nitelikli ifadeler de engellenir. Bunun için
dwh_guard/ner_tr.py dosyasını da aynı klasöre kopyalayın (yalnızca standart kütüphane).
DWH_GUARD_NER=gliner yerel GLiNER modelini kullanır (pip install "dwh-guard-mcp[ner]").
NER istenip yüklenemezse istem engellenir (fail-closed). Değişken yoksa davranış değişmez.
DWH_GUARD_NER_BUDGET_MS (varsayılan 300; sayı değilse varsayılan) aşılırsa stderr'e gecikme uyarısı yazılır.

DWH_GUARD_REDACT_HINT=1 ise engelleme mesajına tersine çevrilebilir anonimleştirme komutu
(`dwh-guard-redact`, issue #17) eklenir. Hook metni kendisi değiştirip göndermez; engelleme aynen kalır.
"""
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


class Blocked(Exception):
    """İstem gönderilmemeli; mesaj kullanıcıya gösterilir."""


def _load_masking():
    sys.path.insert(0, str(HERE))
    repo_mod = HERE.parent.parent / "dwh_guard"
    if repo_mod.is_dir():
        sys.path.insert(1, str(repo_mod))
    try:
        import masking  # dwh_guard/masking.py
        return masking.mask_text, masking.mask_value
    except ModuleNotFoundError:
        raise Blocked("masking.py bulunamadı; istem güvenlik gereği gönderilmedi.") from None
    except BaseException as e:            # yarım kopyalanmış dosya: SyntaxError, AttributeError ...
        raise Blocked(f"masking.py yüklenemedi ({type(e).__name__}); istem güvenlik gereği gönderilmedi.") from None


def _ner_backend():
    """DWH_GUARD_NER ayarlıysa algılayıcıyı döner; ayarlı değilse None. Yüklenemezse engeller."""
    mode = os.environ.get("DWH_GUARD_NER", "").strip().lower()
    if mode in ("", "0", "off", "false", "no"):
        return None
    try:
        import ner_tr  # dwh_guard/ner_tr.py
        return ner_tr, ner_tr.load_backend(mode)
    except BaseException as e:  # ImportError, NERUnavailable, SyntaxError ...
        raise Blocked(f"NER katmanı istendi (DWH_GUARD_NER={mode}) ama yüklenemedi "
                      f"({type(e).__name__}); istem güvenlik gereği gönderilmedi.") from None


def _redact_hint() -> str:
    if os.environ.get("DWH_GUARD_REDACT_HINT", "").strip().lower() not in ("1", "true", "on", "yes"):
        return ""
    return (" Metni yerelde anonimleştirmek için kopyalayıp `dwh-guard-redact encode --pano` çalıştırın; "
            "Claude'un yanıtını `dwh-guard-redact decode --pano` ile yalnızca kendi ekranınızda geri açın.")


def _budget_ms() -> float:
    try:
        return float(os.environ.get("DWH_GUARD_NER_BUDGET_MS") or 300)
    except ValueError:
        return 300.0


def _texts(value) -> list[str]:
    """İstemdeki bütün metinler. Claude Code istemi metin olarak gönderir; içerik blokları da taranır."""
    if isinstance(value, dict):
        return [t for k, v in value.items() for t in (str(k), *_texts(v))]
    if isinstance(value, list):
        return [t for v in value for t in _texts(v)]
    return [] if value is None else [str(value)]


def check(raw: str) -> None:
    """Sorun yoksa sessizce döner; istem gönderilmemeliyse Blocked atar."""
    mask_text, mask_value = _load_masking()
    ner = _ner_backend()
    try:
        data = json.loads(raw)
    except ValueError:
        raise Blocked("hook girdisi ayrıştırılamadı; istem gönderilmedi.") from None
    prompts = [data[k] for k in ("prompt", "user_prompt") if k in data] if isinstance(data, dict) else []
    if not prompts:                       # alan adı değişmişse istem görülemiyor demektir
        raise Blocked("hook girdisinde istem bulunamadı; istem gönderilmedi.")
    text = "\n".join(t for p in prompts for t in _texts(p))
    if not text:
        return
    count = mask_text(text)[1] or mask_value(prompts)[1]   # ikincisi: {"vkn": "..."} gibi ada bağlı kurallar
    if count > 0:
        raise Blocked(
            f"istemde {count} adet kişisel veri veya gizli anahtar "
            "(TCKN/IBAN/e-posta/telefon/kart/VKN/bağlantı dizesi) tespit edildi. "
            "Lütfen hassas verileri çıkarıp tekrar deneyin." + _redact_hint()
        )
    if ner is None:
        return
    mod, detect = ner
    t0 = time.perf_counter()
    ents = detect(text)
    ms = (time.perf_counter() - t0) * 1000
    if mod.should_block(ents):
        raise Blocked(
            f"istemde kişisel veri olabilecek ifadeler tespit edildi: "
            f"{mod.summarize(ents)}. Gerçek kişi adı/adresi yerine kolon adı ya da sentetik örnek kullanın."
            + _redact_hint()
        )
    if ms > _budget_ms():
        _say(f"dwh-guard: NER taraması {ms:.0f} ms sürdü (bütçe {_budget_ms():.0f} ms).")


def _say(text: str) -> None:
    try:
        sys.stderr.buffer.write((text + "\n").encode("utf-8", "replace"))
        sys.stderr.buffer.flush()
    except Exception:                     # stderr kapalıysa karar değişmesin
        pass


if __name__ == "__main__":
    try:
        check(sys.stdin.buffer.read().decode("utf-8", errors="replace").lstrip("\ufeff"))
    except BaseException as e:            # Blocked, RecursionError, SystemExit ... (kapalı başarısızlık)
        _say("dwh-guard DLP engeli: " + (str(e) if isinstance(e, Blocked) else
                                         f"tarama hatası ({type(e).__name__}); istem gönderilmedi."))
        os._exit(2)                       # sys.exit(2) çıkışta akış hatası olursa 120 dönebilir
