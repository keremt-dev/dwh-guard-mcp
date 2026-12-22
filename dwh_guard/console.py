"""Komut satırı giriş noktalarının çıktı kodlaması."""
import sys


def utf8_output() -> None:
    """stdout ve stderr'i UTF-8 yapar. Windows'ta çıktı dosyaya ya da pipe'a yönlendirilince Python cp1252 kullanır ve
    Türkçe harfte UnicodeEncodeError ile düşer (#68). argparse'tan önce çağırın: `--help` metni de Türkçedir."""
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):            # testlerdeki yakalayıcı akışlarda olmayabilir
            s.reconfigure(encoding="utf-8", errors="replace")
