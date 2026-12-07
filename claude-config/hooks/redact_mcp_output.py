"""Claude Code PostToolUse hook'u: MCP araç çıktısını model görmeden önce ikinci kez maskeler.

İKİNCİ katmandır; asıl koruma müşteri ağındaki dwh-guard sunucusundadır.
Kurulum: bu dosyayı ve dwh_guard/masking.py dosyasını AYNI klasöre kopyalayın
(ör. C:\\ProgramData\\ClaudeCode\\hooks\\). Yalnızca standart kütüphane kullanır.

Claude Code 2.1.335'te (Windows) gözlenen tool_response biçimleri:
  - metin içerik döndüren araçlar: [{"type": "text", "text": "..."}]
  - yapılandırılmış çıktı (structured content) döndüren araçlar: '{"result": "..."}' (JSON METNİ)

Kodlama: Windows'ta Python'un stdin/stdout'u varsayılan olarak cp1252/cp1254'tür; Türkçe karakter
yazmak UnicodeEncodeError ile hook'u çökertir ve Claude Code çıktıyı MASKESİZ geçirir. Bu yüzden
stdin/stdout her zaman UTF-8 bayt olarak işlenir.

Kapalı başarısızlık: maskeleme sırasında beklenmeyen bir hata olursa MCP çıktısı tamamen gizlenir.

Hata ayıklama: DWH_HOOK_DEBUG=1 ise gelen JSON hooks klasörüne hook_stdin.log olarak yazılır.
"""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

try:
    from masking import mask_text, mask_value  # dwh_guard/masking.py kopyası
except ImportError:
    print("redact hook: masking.py bulunamadı; hook klasörüne kopyalayın.", file=sys.stderr)
    sys.exit(0)  # çıktıyı engellemeyiz; asıl koruma sunucuda


def _mask_response(resp):
    """str | içerik blokları listesi | dict -> (içerik blokları, maskelenen sayı)"""
    if isinstance(resp, str):
        t, n = mask_text(resp)
        return [{"type": "text", "text": t}], n
    if isinstance(resp, list):
        total, out = 0, []
        for b in resp:
            if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str):
                t, n = mask_text(b["text"])
                total += n
                out.append({**b, "text": t})
            else:
                mb, n = mask_value(b)
                total += n
                out.append(mb)
        return out, total
    masked, n = mask_value(resp)
    return [{"type": "text", "text": json.dumps(masked, ensure_ascii=False)}], n


def _emit(blocks: list, note: str) -> None:
    out = {"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                  "updatedMCPToolOutput": blocks, "additionalContext": note}}
    # ensure_ascii=True: çıktı saf ASCII olur, konsol kodlamasından bağımsızdır.
    sys.stdout.buffer.write(json.dumps(out).encode("ascii"))
    sys.stdout.buffer.flush()


def main() -> None:
    raw = sys.stdin.buffer.read().decode("utf-8", errors="replace").lstrip("﻿")
    if os.environ.get("DWH_HOOK_DEBUG") == "1":
        with (HERE / "hook_stdin.log").open("a", encoding="utf-8") as f:
            f.write(raw + "\n")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return
    if not str(data.get("tool_name", "")).startswith("mcp__"):
        return
    try:
        blocks, n = _mask_response(data.get("tool_response"))
    except Exception as e:  # kapalı başarısızlık: maskeleyemediğimiz çıktıyı modele göstermeyiz
        _emit([{"type": "text", "text": "[dwh-guard hook: cikti maskelenemedi, gizlendi]"}],
              f"dwh-guard hook hatasi: {type(e).__name__}")
        return
    if n == 0:
        return  # değişiklik yok: orijinal çıktı aynen kalır
    _emit(blocks, f"dwh-guard hook: araç çıktısında {n} kişisel veri öğesi maskelendi.")


if __name__ == "__main__":
    main()
