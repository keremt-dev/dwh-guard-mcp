"""Claude Code UserPromptSubmit hook'u: kullanıcı istemi modele gitmeden önce PII/secret tarar.

Danışman yanlışlıkla gerçek müşteri verisini (TCKN, IBAN, e-posta, telefon, kart no, VKN,
DB bağlantı dizesi / API anahtarı) sohbete yapıştırırsa gönderimi exit(2) ile engeller.

Kurulum: bu dosyayı ve dwh_guard/masking.py dosyasını AYNI klasöre kopyalayın
(ör. C:\\ProgramData\\ClaudeCode\\hooks\\). Yalnızca standart kütüphane kullanır.
Kapalı başarısızlık (fail-closed): masking modülü eksikse ya da JSON bozuksa gönderimi engeller.

DWH_GUARD_REDACT_HINT=1 ise engelleme mesajına tersine çevrilebilir anonimleştirme komutu
(`dwh-guard-redact`, issue #17) eklenir. Hook metni kendisi değiştirip göndermez; engelleme aynen kalır.
"""
import json
import os
import sys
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


def _redact_hint() -> str:
    if os.environ.get("DWH_GUARD_REDACT_HINT", "").strip().lower() not in ("1", "true", "on", "yes"):
        return ""
    return (" Metni yerelde anonimleştirmek için kopyalayıp `dwh-guard-redact encode --pano` çalıştırın; "
            "Claude'un yanıtını `dwh-guard-redact decode --pano` ile yalnızca kendi ekranınızda geri açın.")


def main() -> None:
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


if __name__ == "__main__":
    main()
