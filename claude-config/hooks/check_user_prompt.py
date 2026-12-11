"""Claude Code UserPromptSubmit hook'u: kullanıcı istemi modele gitmeden önce PII/secret tarar.

Danışman yanlışlıkla gerçek müşteri verisini (TCKN, IBAN, e-posta, telefon, kart no, VKN,
DB bağlantı dizesi / API anahtarı) sohbete yapıştırırsa gönderimi exit(2) ile engeller.

Kurulum: bu dosyayı ve dwh_guard/masking.py dosyasını AYNI klasöre kopyalayın
(ör. C:\\ProgramData\\ClaudeCode\\hooks\\). Yalnızca standart kütüphane kullanır.
Kapalı başarısızlık (fail-closed): masking modülü eksikse ya da JSON bozuksa gönderimi engeller.

İsteğe bağlı Türkçe NER (issue #15): DWH_GUARD_NER=tr ortam değişkeni ile serbest metindeki
ad-soyad, açık adres ve kişiyle birlikte geçen özel nitelikli ifadeler de engellenir. Bunun için
dwh_guard/ner_tr.py dosyasını da aynı klasöre kopyalayın (yalnızca standart kütüphane).
DWH_GUARD_NER=gliner yerel GLiNER modelini kullanır (pip install "dwh-guard-mcp[ner]").
NER istenip yüklenemezse istem engellenir (fail-closed). Değişken yoksa davranış değişmez.
DWH_GUARD_NER_BUDGET_MS (varsayılan 300) aşılırsa stderr'e gecikme uyarısı yazılır.

DWH_GUARD_REDACT_HINT=1 ise engelleme mesajına tersine çevrilebilir anonimleştirme komutu
(`dwh-guard-redact`, issue #17) eklenir. Hook metni kendisi değiştirip göndermez; engelleme aynen kalır.
"""
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
_REPO_MOD = HERE.parent.parent / "dwh_guard"
if _REPO_MOD.is_dir():
    sys.path.insert(1, str(_REPO_MOD))


def _block(reason: str) -> None:
    sys.stderr.buffer.write((reason + "\n").encode("utf-8"))
    sys.stderr.buffer.flush()
    sys.exit(2)


try:
    from masking import mask_text  # dwh_guard/masking.py
except ImportError:
    _block("dwh-guard DLP engeli: masking.py bulunamadı; istem güvenlik gereği gönderilmedi.")


def _ner_backend():
    """DWH_GUARD_NER ayarlıysa algılayıcıyı döner; ayarlı değilse None. Yüklenemezse engeller."""
    mode = os.environ.get("DWH_GUARD_NER", "").strip().lower()
    if mode in ("", "0", "off", "false", "no"):
        return None
    try:
        import ner_tr  # dwh_guard/ner_tr.py
        return ner_tr, ner_tr.load_backend(mode)
    except Exception as e:  # ImportError, NERUnavailable ...
        _block(f"dwh-guard DLP engeli: NER katmanı istendi (DWH_GUARD_NER={mode}) ama yüklenemedi "
               f"({type(e).__name__}); istem güvenlik gereği gönderilmedi.")


def _redact_hint() -> str:
    if os.environ.get("DWH_GUARD_REDACT_HINT", "").strip().lower() not in ("1", "true", "on", "yes"):
        return ""
    return (" Metni yerelde anonimleştirmek için kopyalayıp `dwh-guard-redact encode --pano` çalıştırın; "
            "Claude'un yanıtını `dwh-guard-redact decode --pano` ile yalnızca kendi ekranınızda geri açın.")


def main() -> None:
    ner = _ner_backend()
    raw = sys.stdin.buffer.read().decode("utf-8", errors="replace").lstrip("\ufeff")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        _block("dwh-guard DLP engeli: hook girdisi ayrıştırılamadı; istem gönderilmedi.")
    prompt = data.get("prompt") or data.get("user_prompt") or ""
    if not isinstance(prompt, str) or not prompt:
        return
    try:
        _, count = mask_text(prompt)
    except Exception as e:
        _block(f"dwh-guard DLP engeli: tarama hatası ({type(e).__name__}); istem gönderilmedi.")
    if count > 0:
        _block(
            f"dwh-guard DLP engeli: istemde {count} adet kişisel veri veya gizli anahtar "
            "(TCKN/IBAN/e-posta/telefon/kart/VKN/bağlantı dizesi) tespit edildi. "
            "Lütfen hassas verileri çıkarıp tekrar deneyin." + _redact_hint()
        )
    if ner is None:
        return
    mod, detect = ner
    t0 = time.perf_counter()
    try:
        ents = detect(prompt)
    except Exception as e:
        _block(f"dwh-guard DLP engeli: NER tarama hatası ({type(e).__name__}); istem gönderilmedi.")
    ms = (time.perf_counter() - t0) * 1000
    if mod.should_block(ents):
        _block(
            f"dwh-guard DLP engeli: istemde kişisel veri olabilecek ifadeler tespit edildi: "
            f"{mod.summarize(ents)}. Gerçek kişi adı/adresi yerine kolon adı ya da sentetik örnek kullanın."
            + _redact_hint()
        )
    budget = float(os.environ.get("DWH_GUARD_NER_BUDGET_MS", "300") or 300)
    if ms > budget:
        sys.stderr.buffer.write(f"dwh-guard: NER taraması {ms:.0f} ms sürdü (bütçe {budget:.0f} ms).\n"
                                .encode("utf-8"))


if __name__ == "__main__":
    main()
