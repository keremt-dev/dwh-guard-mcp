"""Issue #15 (2): isteğe bağlı Türkçe NER DLP katmanı (sezgisel, bağımlılıksız) ve hook entegrasyonu."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from dwh_guard import ner_tr

ROOT = Path(__file__).resolve().parent.parent


def _labels(text):
    return {e.label for e in ner_tr.detect(text)}


def test_person_detection_patterns():
    assert "PERSON" in _labels("Ahmet Yılmaz'ın son siparişlerine bakar mısın?")
    assert "PERSON" in _labels("Müşteri adı: Gülümser Karaoğlu, kaydı kontrol et")      # etiketli, sözlük dışı
    assert "PERSON" in _labels("Sayın Tuğrul Bayraktar adına açılan hesap")
    assert "PERSON" in _labels("Nermin Hanım dün aradı")
    assert "PERSON" in _labels("AYŞE DEMİR isimli müşteri")
    assert "PERSON" in _labels("Kemal Albayrakoğlu ile ilgili kayıt")                    # -oğlu soyadı


def test_address_requires_two_components():
    assert "ADDRESS" in _labels("Adres: Kızılay Mah. Atatürk Cad. No: 12 Daire: 4 Çankaya/Ankara")
    assert "ADDRESS" in _labels("Bahçelievler Mahallesi 7. Sokak No:3")
    assert "ADDRESS" not in _labels("adres kolonunda kaç NULL var?")
    assert "ADDRESS" not in _labels("sokak bazında dağılım çıkar")


def test_special_category_only_with_person():
    labels = _labels("Mehmet Öztürk'ün diyabet tanısı ve kan grubu kayıtlı mı?")
    assert {"PERSON", "SPECIAL"} <= labels
    assert "SPECIAL" not in _labels("sağlık verisi tablosunda teşhis kolonunun doluluk oranı nedir?")


@pytest.mark.parametrize("text", [
    "musteri tablosunda ad ve soyad kolonlarında kaç NULL var?",
    "Ankara ve İzmir şehirlerinde müşteri dağılımı nedir?",
    "Deniz Kenarı şubesinin satışlarını özetle",
    "Can you check duplicates in the orders table?",
    "Yetim sipariş kontrolünü OK/HATA olarak ver",
    "Garanti Bankası ödemelerinde tutar aralığı kontrolü",
    "v_aktif_musteri ile musteri mutabakatını yap",
])
def test_dq_prompts_not_flagged(text):
    assert ner_tr.should_block(ner_tr.detect(text)) is False, ner_tr.detect(text)


def test_entities_do_not_leak_in_summary():
    ents = ner_tr.detect("Ahmet Yılmaz, Kızılay Mah. Atatürk Cad. No: 12")
    summary = ner_tr.summarize(ents)
    assert "Ahmet" not in summary and "Kızılay" not in summary and "PERSON" in summary


def test_gliner_backend_adapter_with_fake_model(monkeypatch):
    class FakeModel:
        def predict_entities(self, text, labels, threshold=0.5):
            assert "person" in labels
            i = text.index("Zerrin")
            return [{"text": "Zerrin Ak", "label": "person", "start": i, "end": i + 9, "score": 0.93}]
    detect = ner_tr.load_backend("gliner", model=FakeModel())
    ents = detect("dün Zerrin Ak aradı")
    assert [(e.label, e.source) for e in ents] == [("PERSON", "gliner")]


def test_gliner_backend_missing_raises():
    if ner_tr._gliner_available():
        pytest.skip("gliner kurulu")
    with pytest.raises(ner_tr.NERUnavailable):
        ner_tr.load_backend("gliner")


# ---------------------------------------------------------------- hook
def _hook(tmp_path, prompt, env_extra=None, copy_ner=True):
    shutil.copy(ROOT / "claude-config" / "hooks" / "check_user_prompt.py", tmp_path)
    shutil.copy(ROOT / "dwh_guard" / "masking.py", tmp_path)
    if copy_ner:
        shutil.copy(ROOT / "dwh_guard" / "ner_tr.py", tmp_path)
    env = {k: v for k, v in os.environ.items() if not k.startswith("DWH_GUARD_NER")}
    env.update(env_extra or {})
    return subprocess.run([sys.executable, str(tmp_path / "check_user_prompt.py")],
                          input=json.dumps({"prompt": prompt}).encode("utf-8"), capture_output=True, env=env)


def test_hook_default_unchanged_without_ner(tmp_path):
    r = _hook(tmp_path, "Ahmet Yılmaz'ın siparişlerine bak", copy_ner=False)
    assert r.returncode == 0                                 # NER kapalı: mevcut davranış


def test_hook_blocks_person_when_ner_enabled(tmp_path):
    r = _hook(tmp_path, "Ahmet Yılmaz'ın siparişlerine bak", {"DWH_GUARD_NER": "tr"})
    assert r.returncode == 2
    err = r.stderr.decode("utf-8")
    assert "Ahmet" not in err and "Yılmaz" not in err and "ad-soyad" in err
    ok = _hook(tmp_path, "musteri tablosunda ad kolonunda kaç NULL var?", {"DWH_GUARD_NER": "tr"})
    assert ok.returncode == 0


def test_hook_fail_closed_when_ner_requested_but_unavailable(tmp_path):
    r = _hook(tmp_path, "temiz bir istem", {"DWH_GUARD_NER": "tr"}, copy_ner=False)
    assert r.returncode == 2 and "NER" in r.stderr.decode("utf-8")
    if not ner_tr._gliner_available():
        r = _hook(tmp_path, "temiz bir istem", {"DWH_GUARD_NER": "gliner"})
        assert r.returncode == 2


def test_ner_eval_metrics_documented():
    """Sentetik etiketli derlemde yakalama oranı ve süre; regex DLP ile karşılaştırma."""
    from evals.ner_eval import run
    rep = run()
    tr, rx = rep["tr_heuristic"], rep["regex_dlp"]
    assert tr["block"]["precision"] >= 0.9 and tr["block"]["recall"] >= 0.85
    assert tr["PERSON"]["recall_in_lexicon"] >= tr["PERSON"]["recall_out_of_lexicon"]
    assert rx["block"]["recall"] < 0.2                      # regex ad-soyad/adres yakalayamaz
    assert tr["latency_ms"]["p95"] < 50
