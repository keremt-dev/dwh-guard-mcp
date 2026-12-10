import pytest

from dwh_guard.db import sanitize_error
from dwh_guard.masking import mask_text, mask_value


def test_tckn_valid_masked_invalid_kept():
    t, n = mask_text("kimlik 10000000146 ve 12345678901")
    assert "[MASKED:TCKN]" in t and "12345678901" in t and n == 1


def test_email_phone_iban_card():
    s = ("mail ali.veli@ornek.com.tr tel 0532 123 45 67 iban TR33 0006 1005 1978 6457 8413 26 "
         "kart 4111 1111 1111 1111")
    t, n = mask_text(s)
    for label in ("EMAIL", "TELEFON", "IBAN", "KART"):
        assert f"[MASKED:{label}]" in t, t
    assert n == 4


def test_counts_and_dates_untouched():
    v, n = mask_value({"satir": 5320, "tarih": "2025-06-01", "oran": 0.25, "liste": [1, 2]})
    assert n == 0 and v["satir"] == 5320 and v["tarih"] == "2025-06-01"


def test_int_tckn_masked():
    v, n = mask_value({"x": 10000000146})
    assert v["x"] == "[MASKED:TCKN]" and n == 1


def test_dict_keys_and_extended_patterns_masked():
    # Dict anahtarında PII maskelenmeli
    v, n = mask_value({"10000000146": 5, "ali@ornek.com": "ok"})
    assert "[MASKED:TCKN]" in v and "[MASKED:EMAIL]" in v and n == 2

    # Sabit telefon maskelenmeli; 5 ile başlamayan çıplak 10 haneli sayı (ID) dokunulmamalı
    t, n = mask_text("ofis 0212 555 44 33 ve +90 (312) 444-55-66 ama id=4123456789")
    assert t.count("[MASKED:TELEFON]") == 2 and "4123456789" in t and n == 2

    # Ayraçsız 10 haneli GSM (DWH'larda yaygın) son savunma olarak maskelenir
    t, n = mask_text("gsm 5321234567")
    assert "5321234567" not in t and "[MASKED:TELEFON]" in t and n == 1

    # Küçük harfli IBAN da maskelenir
    t, n = mask_text("iban tr330006100519786457841326")
    assert "[MASKED:IBAN]" in t and n == 1

    # Uluslararası IBAN + mod-97 doğrulaması
    t, n = mask_text("de DE89370400440532013000 ve bozuk TR000006100519786457841326")
    assert "[MASKED:IBAN]" in t and "TR000006100519786457841326" in t and n == 1

    # Etiketli geçerli VKN (1234567890 geçerli değil; 1000000009 checksum test edelim)
    from dwh_guard.masking import _vkn_valid
    valid_vkn = next(f"123456789{d}" for d in range(10) if _vkn_valid(f"123456789{d}"))
    invalid_vkn = f"123456789{(int(valid_vkn[-1]) + 1) % 10}"
    t, n = mask_text(f"VKN: {valid_vkn} ve vkn: {invalid_vkn}")
    assert "[MASKED:VKN]" in t and invalid_vkn in t and n == 1

    # Bağlantı dizesi, API anahtarı, Bearer ve parola
    s = ("url postgresql://user:gizli123@db.local:5432/dwh "
         "key sk-ant-abcdefghijklmnopqrstuv "
         "auth Bearer abcdefghijklmnopqrstuvwxyz1234 "
         "password=cokgizliparola")
    t, n = mask_text(s)
    assert t.count("[MASKED:SECRET]") == 4 and "gizli123" not in t and "cokgizliparola" not in t and n == 4


def test_sanitize_error_hides_values():
    err = Exception('invalid input syntax for type integer: "Ahmet Yılmaz"\nDETAIL: ...')
    msg = sanitize_error(err, "SELECT COUNT(*) FROM musteri WHERE musteri_id = ad")
    assert "Ahmet" not in msg and "<gizli>" in msg
    err2 = Exception('column "tcknn" does not exist')
    assert '"tcknn"' in sanitize_error(err2, "SELECT COUNT(tcknn) FROM musteri")


class _TrinoLikeError(Exception):
    """trino.exceptions.TrinoUserError gibi: str() tüm mesajı message="..." içine koyar."""
    error_name = "COLUMN_NOT_FOUND"

    def __init__(self, message):
        self.message = message
        super().__init__(f'TrinoUserError(type=USER_ERROR, name=COLUMN_NOT_FOUND, message="{message}")')


def test_sanitize_trino_style_error_keeps_message():
    sql = "SELECT olmayan_kolon FROM musteri"
    msg = sanitize_error(_TrinoLikeError("line 1:8: Column 'olmayan_kolon' cannot be resolved"), sql)
    assert msg.startswith("COLUMN_NOT_FOUND:") and "'olmayan_kolon'" in msg
    leak = sanitize_error(_TrinoLikeError("Cannot cast 'Ahmet Yılmaz' to bigint"), "SELECT SUM(CAST(ad AS BIGINT))")
    assert "Ahmet" not in leak and "'<gizli>'" in leak


# ---------- Issue #12: ek gizli anahtar desenleri, etiketli plaka/pasaport, JSON/dict içinde VKN ----------
# Örnekler sentetiktir ve çalışma anında birleştirilir: repoda gerçek biçimli bir sır dizesi durmasın
# (GitHub secret scanning / push protection yanlış alarmı da önlenir).
_JWT = "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiIxMjM0In0" + "." + "abcDEF123_-xyzXYZ456"
_PEM = ("-----BEGIN " + "RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf\n"
        "9Cnzj4p4WGeKLs1Pt8Qu\n-----END " + "RSA PRIVATE KEY-----")
_GOOGLE = "AI" + "za" + "Sy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
_AZURE = ("DefaultEndpointsProtocol=https;AccountName=ornek;Account" + "Key=" + "Zm9vYmFyYmF6cXV4" * 4
          + "==;EndpointSuffix=core.windows.net")
_SAS = "SharedAccess" + "Signature=sv=2022-11-02&ss=b&sig=" + "abcdEFGH1234" * 3 + "%3D"
_SAS_URL = "https://ornek.blob.core.windows.net/c/x.csv?sv=2022-11-02&sp=r&s" + "ig=" + "abcdEFGH1234" * 3 + "%3D"
_SLACK_HOOK = "https://hooks." + "slack.com/services/" + "T0000AAAA/B0000BBBB/" + "x" * 24
_SLACK_TOKEN = "xo" + "xb-" + "1234567890-" + "abcdefghijKLMNOP"
_TEAMS_HOOK = ("https://ornek." + "webhook.office.com/webhookb2/" + "1" * 8 + "-aaaa-bbbb-cccc-" + "2" * 12
               + "@x/IncomingWebhook/" + "a" * 32 + "/b")



@pytest.mark.parametrize("name,secret", [
    ("jwt", _JWT), ("pem", _PEM), ("google", _GOOGLE), ("azure", _AZURE), ("sas", _SAS),
    ("sas_url", _SAS_URL), ("slack_hook", _SLACK_HOOK), ("slack_token", _SLACK_TOKEN), ("teams", _TEAMS_HOOK),
])
def test_extended_secret_patterns_masked(name, secret):
    t, n = mask_text(f"onceki metin {secret} sonraki metin")
    assert n >= 1 and "[MASKED:SECRET]" in t, (name, t)
    assert "onceki metin" in t and "sonraki metin" in t, (name, t)
    # Gizli kısım (imza, anahtar gövdesi) çıktıda kalmamalı
    for frag in ("abcDEF123_-xyzXYZ456", "MIIBOgIBAAJB", "A1b2C3d4E5f6", "Zm9vYmFyYmF6cXV4",
                 "abcdEFGH1234", "x" * 24, "abcdefghijKLMNOP", "a" * 32):
        assert frag not in t, (name, frag, t)


def test_extended_secret_patterns_no_false_positives():
    s = ("rapor https://ornek.com/services/a/b ve eyJ kisa, AIza kisa, sig: imza alani yok, "
         "AccountName=ornek;EndpointSuffix=core.windows.net -----BEGIN CERTIFICATE-----")
    t, n = mask_text(s)
    assert n == 0 and t == s, t


def test_labeled_plate_and_passport_masked():
    t, n = mask_text("arac plaka: 06 ABC 1234, plaka no 34AB123 ve pasaport no: U12345678")
    assert t.count("[MASKED:PLAKA]") == 2 and "[MASKED:PASAPORT]" in t and n == 3, t
    assert "06 ABC 1234" not in t and "U12345678" not in t
    # Etiketsiz: teknik metinde yanlış pozitif (bellek boyutu, ürün kodu) üretmesin
    s = "sunucu 16 GB 2048 MHz, model A12345678, 34 AB 123 numaralı oda"
    t, n = mask_text(s)
    assert n == 0 and t == s


def _valid_vkn() -> str:
    from dwh_guard.masking import _vkn_valid
    return next(f"123456789{d}" for d in range(10) if _vkn_valid(f"123456789{d}"))


def test_vkn_in_json_text_and_dict_values_masked():
    v = _valid_vkn()
    # MCP çıktıları ve hook'a gelen tool_response JSON metnidir: "vkn": "..." biçimi
    t, n = mask_text('{"vkn": "%s", "vergi_no": %s, "tax_id": "%s"}' % (v, v, v))
    assert v not in t and t.count("[MASKED:VKN]") == 3 and n == 3, t
    # mask_value dict anahtarını etiket olarak kullanır (değer metin ya da sayı olabilir)
    out, n = mask_value({"vkn": v, "vergi_kimlik_no": int(v), "plaka": "06 ABC 1234",
                         "pasaport_no": "U12345678", "id": v})
    assert out["vkn"] == "[MASKED:VKN]" and out["vergi_kimlik_no"] == "[MASKED:VKN]"
    assert out["plaka"] == "[MASKED:PLAKA]" and out["pasaport_no"] == "[MASKED:PASAPORT]"
    # Etiketsiz 10 haneli sayı bilinçli olarak dokunulmaz (VKN checksum'ı rastgele sayıların ~%10'unda tutar)
    assert out["id"] == v and n == 4
