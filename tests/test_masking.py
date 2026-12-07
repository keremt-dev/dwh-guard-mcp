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
