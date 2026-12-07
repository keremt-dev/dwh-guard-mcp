"""Veritabanı erişimi (SQLAlchemy). Her sorgu kendi bağlantısında çalışır ve rollback edilir."""
from __future__ import annotations

import datetime as dt
import decimal
import re
from typing import Any

from sqlalchemy import create_engine, inspect
from sqlalchemy import types as sqltypes


class Database:
    def __init__(self, url: str, session_init_sql: list[str], connect_args: dict | None = None,
                 pool_size: int | None = None, max_overflow: int | None = None,
                 pool_timeout: int | None = None):
        # connect_args örn. Trino: {"session_properties": {"query_max_execution_time": "30s"},
        #                          "http_scheme": "https", "verify": "C:/certs/ca.pem"}
        kwargs: dict[str, Any] = {"pool_pre_ping": True, "connect_args": connect_args or {}}
        if not url.lower().startswith("sqlite"):
            if pool_size is not None:
                kwargs["pool_size"] = pool_size
            if max_overflow is not None:
                kwargs["max_overflow"] = max_overflow
            if pool_timeout is not None:
                kwargs["pool_timeout"] = pool_timeout
        self.engine = create_engine(url, **kwargs)
        self.session_init_sql = session_init_sql

    def inspector(self):
        return inspect(self.engine)

    def _run_session_init(self, conn) -> None:
        for s in self.session_init_sql:
            conn.exec_driver_sql(s)

    def execute(self, sql: str, max_rows: int) -> tuple[list[str], list[tuple]]:
        with self.engine.connect() as conn:
            try:
                self._run_session_init(conn)
                res = conn.exec_driver_sql(sql)
                cols = list(res.keys())
                rows = [tuple(r) for r in res.fetchmany(max_rows + 1)]
                if len(rows) > max_rows:
                    raise RuntimeError(f"Sorgu {max_rows} satırdan fazla döndürdü; sonuç gönderilmedi.")
                return cols, rows
            finally:
                conn.rollback()

    def query(self, sql: str, params: dict, max_rows: int) -> tuple[list[str], list[tuple]]:
        """Parametreli metadata sorgusu (information_schema vb.); kullanıcı SQL'i için DEĞİL."""
        from sqlalchemy import text
        with self.engine.connect() as conn:
            try:
                self._run_session_init(conn)
                res = conn.execute(text(sql), params)
                cols = list(res.keys())
                rows = [tuple(r) for r in res.fetchmany(max_rows + 1)]
                return cols, rows
            finally:
                conn.rollback()


def type_family(t: Any) -> str:
    if isinstance(t, (sqltypes.String, sqltypes.Text, sqltypes.Enum)):
        return "string"
    if isinstance(t, (sqltypes.Integer, sqltypes.Numeric, sqltypes.Float)):
        return "numeric"
    if isinstance(t, (sqltypes.Date, sqltypes.DateTime, sqltypes.Time)):
        return "temporal"
    if isinstance(t, sqltypes.Boolean):
        return "boolean"
    return "other"


def to_jsonable(v: Any) -> Any:
    if isinstance(v, decimal.Decimal):
        return int(v) if v == v.to_integral_value() else float(v)
    if isinstance(v, (dt.date, dt.datetime, dt.time)):
        return v.isoformat()
    if isinstance(v, (bytes, bytearray, memoryview)):
        return "[İKİLİ VERİ GİZLENDİ]"
    return v


_QUOTED = re.compile(r"(\"[^\"]*\"|'[^']*')")


def sanitize_error(err: Exception, submitted_sql: str = "", known_names: set[str] | None = None) -> str:
    """DB hata mesajlarından veri sızıntısını önler: yalnızca ilk satır tutulur; tırnak
    içindeki ifadeler, gönderilen SQL'de ya da bilinen isimlerde geçmiyorsa gizlenir
    (ör. `invalid input syntax: "Ahmet"` -> `invalid input syntax: "<gizli>"`)."""
    orig = getattr(err, "orig", None) or err
    inner = getattr(orig, "message", None)
    if isinstance(inner, str) and inner.strip():
        # Trino vb. sürücüler tüm mesajı message="..." içinde verir; tırnak kuralı onu
        # bütünüyle gizlemesin diye iç mesaj alınır (örn. "PERMISSION_DENIED: Access Denied: ...")
        name = getattr(orig, "error_name", None)
        msg = (f"{name}: " if isinstance(name, str) else "") + inner.strip().splitlines()[0]
    else:
        msg = str(orig).strip().splitlines()[0] if str(orig).strip() else type(err).__name__
    sql_l = submitted_sql.lower()
    known = {n.lower() for n in (known_names or set())}

    def repl(m: re.Match) -> str:
        q = m.group(0)
        inner = q[1:-1]
        if inner and (inner.lower() in sql_l or inner.lower() in known):
            return q
        return f"{q[0]}<gizli>{q[-1]}"

    return _QUOTED.sub(repl, msg)[:500]
