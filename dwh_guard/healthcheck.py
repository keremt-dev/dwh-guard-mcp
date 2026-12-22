"""Container HEALTHCHECK: `python -m dwh_guard.healthcheck [port]`. Sunucu sağlıklıysa çıkış 0, değilse 1.

Sunucu TLS ile de düz HTTP ile de (TLS'i reverse proxy üstlendiğinde) dinleyebilir; ikisi de denenir (#64). Önce HTTP:
TLS sunucusu düz isteği sessizce kapatır, düz sunucu ise TLS isteğini her denemede uyarı olarak günlüğe yazar.
Sertifika doğrulanmaz: istek container'ın kendi 127.0.0.1 adresine gider, kimlik bilgisi taşımaz ve sertifikadaki ad
127.0.0.1 değildir. urllib kullanılmaz; HTTP_PROXY tanımlıysa isteği proxy'ye yollardı."""
from __future__ import annotations

import http.client
import json
import ssl
import sys


def healthy(port: int = 8765, timeout: float = 2.0) -> bool:
    ctx = ssl._create_unverified_context()
    for make in (lambda: http.client.HTTPConnection("127.0.0.1", port, timeout=timeout),
                 lambda: http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=ctx)):
        conn = make()
        try:
            conn.connect()
        except OSError:                       # port kapalı (ya da TLS kurulamadı): ikinci deneme anlamsız
            return False
        try:
            conn.request("GET", "/health")
            r = conn.getresponse()
            if r.status == 200 and json.loads(r.read(1024)).get("status") == "ok":
                return True
        except (OSError, http.client.HTTPException, ValueError, AttributeError):
            pass
        finally:
            conn.close()
    return False


if __name__ == "__main__":
    sys.exit(0 if healthy(int(sys.argv[1]) if len(sys.argv) > 1 else 8765) else 1)
