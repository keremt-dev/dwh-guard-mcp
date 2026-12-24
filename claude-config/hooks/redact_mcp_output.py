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

Kapalı başarısızlık: modülün yüklenmesi dahil HER hatada MCP çıktısı tamamen gizlenir. Claude Code 0 ve 2
dışındaki çıkış kodlarını engelleyici saymaz ve çıktıyı MASKESİZ geçirir; bu yüzden hiçbir yol 1 ile bitmez (#63).
Python'un bulunamaması ve zaman aşımı betiğin içinden yakalanamaz; kurulumu docs/kurulum.md'deki komutla deneyin.

Hata ayıklama: DWH_HOOK_DEBUG=1 ise gelen JSON hooks klasörüne hook_stdin.log olarak yazılır.
"""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _emit(blocks: list, note: str) -> None:
    out = {"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                  "updatedMCPToolOutput": blocks, "additionalContext": note}}
    # ensure_ascii=True: çıktı saf ASCII olur, konsol kodlamasından bağımsızdır.
    data = json.dumps(out).encode("ascii")
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def _hide(why: str) -> None:
    _emit([{"type": "text", "text": f"[dwh-guard hook: {why}, cikti gizlendi]"}], f"dwh-guard hook hatasi: {why}")


def _load_masking():
    sys.path.insert(0, str(HERE))
    # Repo içi doğrudan kullanımda kopya gerekmeden dwh_guard/masking.py bulunabilsin
    repo_mod = HERE.parent.parent / "dwh_guard"
    if repo_mod.is_dir():
        sys.path.insert(1, str(repo_mod))
    import masking  # dwh_guard/masking.py
    return masking.mask_text, masking.mask_value


def _mask_response(resp, mask_text, mask_value):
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


def _debug_log(raw: str, mask_text) -> None:
    """Hata ayıklama günlüğü dahi maskelenerek yazılır (diske ham PII düşmesin). Yazılamazsa maskeleme sürer."""
    masked_raw, _ = mask_text(raw)
    try:
        with (HERE / "hook_stdin.log").open("a", encoding="utf-8") as f:
            f.write(masked_raw + "\n")
    except OSError as e:
        print(f"redact hook: gunluk yazilamadi ({type(e).__name__})", file=sys.stderr)


def main() -> None:
    raw = sys.stdin.buffer.read().decode("utf-8", errors="replace").lstrip("\ufeff")
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("tool_name"), str):
        raise ValueError("beklenmeyen hook girdisi")
    if not data["tool_name"].startswith("mcp__"):
        return
    if "tool_response" not in data:       # alan adı değişmişse maskelenecek veri görülemiyor demektir
        raise KeyError("tool_response")
    mask_text, mask_value = _load_masking()
    if os.environ.get("DWH_HOOK_DEBUG") == "1":
        _debug_log(raw, mask_text)
    blocks, n = _mask_response(data["tool_response"], mask_text, mask_value)
    if n:                                 # n == 0: değişiklik yok, orijinal çıktı aynen kalır
        _emit(blocks, f"dwh-guard hook: araç çıktısında {n} kişisel veri öğesi maskelendi.")


if __name__ == "__main__":
    try:
        main()
    except BaseException as e:            # SyntaxError, SystemExit, RecursionError ... (kapalı başarısızlık)
        try:
            # Yalnızca hatanın türü yazılır; mesaj, girdiden parça içerebilir.
            _hide(type(e).__name__)
        except BaseException:
            os._exit(2)                   # stdout da yazılamıyorsa: en azından hata engelleyici türden olsun
