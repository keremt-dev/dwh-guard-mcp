"""Veritabanı erişimi (SQLAlchemy). Her sorgu kendi bağlantısında çalışır ve rollback edilir."""
from __future__ import annotations

import datetime as dt
import decimal
import re
from typing import Any

from sqlalchemy import create_engine, event, inspect
from sqlalchemy import types as sqltypes


# Parametresiz ham SQL: sürücüye boş parametre listesi GEÇİLMEZ. psycopg ve MySQL sürücüleri
# parametre listesi verildiğinde SQL'deki '%' işaretini yer tutucu sayar; LIKE 'a%' çöker.
_NO_PARAMS = {"no_parameters": True}


# Zaman aşımı oturum SQL'iyle verilemeyen motorlar: sürücü bağlantısının özelliği ve saniye çarpanı
# (pyodbc Connection.timeout saniye, python-oracledb Connection.call_timeout milisaniye; tek gidiş-dönüş içindir).
CLIENT_TIMEOUT = {"mssql": ("timeout", 1), "oracle": ("call_timeout", 1000)}


class Database:
    def __init__(self, url: str, session_init_sql: list[str], connect_args: dict | None = None,
                 pool_size: int | None = None, max_overflow: int | None = None,
                 pool_timeout: int | None = None, query_timeout_s: int | None = None):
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
        attr = CLIENT_TIMEOUT.get(self.engine.dialect.name)
        if query_timeout_s and attr:
            @event.listens_for(self.engine, "connect")
            def _set_timeout(dbapi_conn, record):
                setattr(dbapi_conn, attr[0], query_timeout_s * attr[1])

    def client_timeout_s(self) -> float | None:
        """Sürücü tarafındaki sorgu zaman aşımı (saniye); bu motorda oturum ayarı kullanılıyorsa ya da kapalıysa None."""
        attr = CLIENT_TIMEOUT.get(self.engine.dialect.name)
        if attr is None:
            return None
        with self.engine.connect() as conn:
            return (getattr(conn.connection.dbapi_connection, attr[0], 0) or 0) / attr[1] or None

    def inspector(self):
        return inspect(self.engine)

    def denormalize(self, name: str | None) -> str | None:
        """SQLAlchemy'nin bildirdiği adı veritabanındaki gerçek yazımına çevirir.

        Oracle (ve Snowflake) tırnaksız adları BÜYÜK harfle saklar; SQLAlchemy bunları küçük harfle
        bildirir (MUSTERI -> musteri). Araçlar adı tırnak içinde yazdığı için geri çevrilmezse
        `"dwh"."musteri"` aranır ve bulunamaz (ORA-00942). Diğer veritabanlarında ad değişmez."""
        dialect = getattr(self.engine, "dialect", None)
        if name and getattr(dialect, "requires_name_normalize", False):
            return dialect.denormalize_name(name)
        return name

    def _run_session_init(self, conn) -> None:
        for s in self.session_init_sql:
            conn.exec_driver_sql(s, execution_options=_NO_PARAMS)

    def execute(self, sql: str, max_rows: int) -> tuple[list[str], list[tuple]]:
        with self.engine.connect() as conn:
            try:
                self._run_session_init(conn)
                res = conn.exec_driver_sql(sql, execution_options=_NO_PARAMS)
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

    # ---------- çalıştırmadan derleme (validate_sql: SQL Server ve Oracle) ----------
    def execute_with_session_setting(self, on_sql: str, off_sql: str, sql: str,
                                     max_rows: int) -> tuple[list[str], list[tuple]]:
        """Oturum boyunca KALICI bir ayarı (ör. SQL Server `SET SHOWPLAN_XML ON`) yalnızca tek
        ifade için açar ve ayar açık hâlde bağlantının havuza dönmesini engeller.

        Sıra: session_init -> on_sql -> sql -> off_sql -> rollback. off_sql, ifade hata verse de
        gönderilir. off_sql gönderilemezse bağlantı havuza geri VERİLMEZ (invalidate): ayarın
        açık kaldığı bir bağlantı sonraki run_check'e düşerse o sorgu çalışmaz, plan döner."""
        with self.engine.connect() as conn:
            armed = False
            try:
                self._run_session_init(conn)
                armed = True            # on_sql yarıda kesilse bile off_sql gönderilsin
                conn.exec_driver_sql(on_sql, execution_options=_NO_PARAMS)
                res = conn.exec_driver_sql(sql, execution_options=_NO_PARAMS)
                try:
                    if not res.returns_rows:
                        return [], []
                    cols = list(res.keys())
                    rows = [tuple(r) for r in res.fetchmany(max_rows)]
                    return cols, rows
                finally:
                    res.close()         # açık imleç varken off_sql gönderilemez (pyodbc: "busy")
            finally:
                if armed:
                    try:
                        conn.exec_driver_sql(off_sql, execution_options=_NO_PARAMS)
                        conn.rollback()
                    except BaseException as e:
                        conn.invalidate()
                        if not isinstance(e, Exception):
                            raise
                else:
                    conn.rollback()

    def showplan_tsql(self, sql: str, max_rows: int = 20) -> tuple[list[str], list[tuple]]:
        """SQL Server: ifadeyi ÇALIŞTIRMADAN derler ve tahmini planı (XML) döner.
        SHOWPLAN açıkken sunucu hiçbir ifadeyi yürütmez; olmayan tablo/kolon derlemede hata verir.
        Kullanıcıda veritabanı düzeyinde SHOWPLAN izni gerekir."""
        assert_compile_only_statement(sql)
        return self.execute_with_session_setting(TSQL_SHOWPLAN_ON, TSQL_SHOWPLAN_OFF, sql, max_rows)

    def parse_only_oracle(self, sql: str) -> None:
        """Oracle: ifadeyi DBMS_SQL.PARSE ile yalnızca ayrıştırır (tablo/kolon/yetki denetimi).
        Çalıştırmaz ve hiçbir tabloya yazmaz (EXPLAIN PLAN'ın aksine PLAN_TABLE'a da).

        DİKKAT: DBMS_SQL.PARSE, DDL'i ayrıştırırken ÇALIŞTIRIR. Bu yüzden ifade bağlama
        değişkeniyle geçer (PL/SQL metnine eklenmez) ve yalnızca SELECT/DML ile başlıyorsa
        gönderilir; çağıran katmandaki AST denetiminden bağımsız ikinci bir kapıdır."""
        assert_compile_only_statement(sql)
        if len(sql.encode("utf-8")) > ORACLE_PARSE_MAX_BYTES:
            raise ValueError(f"İfade {ORACLE_PARSE_MAX_BYTES} bayttan uzun; Oracle'da ayrıştırılamaz.")
        with self.engine.connect() as conn:
            try:
                self._run_session_init(conn)
                conn.exec_driver_sql(ORACLE_PARSE_BLOCK, {"stmt": sql})
            finally:
                conn.rollback()


TSQL_SHOWPLAN_ON = "SET SHOWPLAN_XML ON"      # kendi batch'inde tek ifade olmalı
TSQL_SHOWPLAN_OFF = "SET SHOWPLAN_XML OFF"
ORACLE_PARSE_MAX_BYTES = 32000                # VARCHAR2 bağlama değişkeni sınırı (32767) altında
ORACLE_PARSE_BLOCK = """\
DECLARE
  c INTEGER;
BEGIN
  c := DBMS_SQL.OPEN_CURSOR;
  BEGIN
    DBMS_SQL.PARSE(c, :stmt, DBMS_SQL.NATIVE);
  EXCEPTION WHEN OTHERS THEN
    DBMS_SQL.CLOSE_CURSOR(c);
    RAISE;
  END;
  DBMS_SQL.CLOSE_CURSOR(c);
END;"""

COMPILE_ONLY_KEYWORDS = ("SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE")
_LEADING_NOISE = re.compile(r"\s+|--[^\n]*|/\*.*?\*/|\(", re.S)
_WORD = re.compile(r"[A-Za-z_]+")


def _leading_words(sql: str, n: int = 2) -> list[str]:
    """Baştaki boşluk, yorum ve parantezler atlanarak ilk n sözcük (büyük harf)."""
    words: list[str] = []
    pos = 0
    while len(words) < n:
        m = _LEADING_NOISE.match(sql, pos)
        while m and m.end() > pos:
            pos = m.end()
            m = _LEADING_NOISE.match(sql, pos)
        m = _WORD.match(sql, pos)
        if not m:
            break
        words.append(m.group(0).upper())
        pos = m.end()
    return words


def first_keyword(sql: str) -> str:
    """Baştaki boşluk, yorum ve parantezlerden sonraki ilk anahtar sözcük (büyük harf)."""
    return (_leading_words(sql, 1) or [""])[0]


def assert_compile_only_statement(sql: str) -> None:
    """Çalıştırmadan derleme yollarına yalnızca SELECT/DML gider; DDL ve komutlar reddedilir."""
    words = _leading_words(sql, 2)
    kw = words[0] if words else ""
    # UPDATE STATISTICS (SQL Server) bir DML değil, bakım komutudur
    if kw not in COMPILE_ONLY_KEYWORDS or words[1:] == ["STATISTICS"]:
        raise ValueError(
            f"Yalnızca SELECT/DML çalıştırılmadan derlenebilir (gelen: {' '.join(words) or '?'}); "
            "DDL gönderilmez.")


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


# Tırnak karakterleri. "doesn't" / "can't" içindeki kesme işareti sayılmaz.
_QUOTE = re.compile(r"(?<=n)'(?=t\b)|([\"'“”„«»])")
_WORD = re.compile(r"[^\W\d_]+")
# Hata şablonlarının tırnaktan SONRA gelen sözcükleri. Listede olmayan sözcük veri sayılır ve gizlenir; eksik
# sözcük yalnızca mesajı kısaltır, sızıntı yaratmaz.
_TEMPLATE_WORDS = frozenset("""
a aggregate ambiguous an and appear are argument as at because be bigint boolean but by bytea cannot cast char clause
column columns contained conversion convert converted converting data database date datetime decimal denied didn does
doesn double either exist exists expected expression failed field float for found from function group having identifier
if implicit in incorrect int integer into invalid is isn it json line list missing must name named no not number numeric
nvarchar object of on operator or order out permission position precision range real reference referenced relation
required resolved schema select smallint specified sqlexecdirectw sqlexecute sqlfetch sqlgetdata statement string
subquery syntax t table text the there this time timestamp tinyint to type unknown unsupported used user valid value
varchar view was were where with without zone
""".split())
# Değeri tırnaksız, iki noktadan sonra yazan mesajlar (Trino DateOperators: "Value cannot be cast to date: <değer>").
_UNQUOTED_VALUE = re.compile(r"(?i)\b(?:cannot be cast to [\w ()]+|bad \w+ value)\s*:")
_VALUE_ERRORS = {"INVALID_CAST_ARGUMENT", "INVALID_FUNCTION_ARGUMENT", "NUMERIC_VALUE_OUT_OF_RANGE"}   # Trino
_TRINO_LINE = re.compile(r"line \d+:\d+: ")
_SQLSTATE = re.compile(r"[0-9A-Z]{5}")


def _is_odbc_args(args: Any) -> bool:
    return (isinstance(args, tuple) and len(args) == 2 and all(isinstance(a, str) for a in args)
            and _SQLSTATE.fullmatch(args[0]) is not None and bool(args[1].strip()))


def sanitize_error(err: Exception, submitted_sql: str = "", known_names: set[str] | None = None) -> str:
    """DB hata mesajlarından veri sızıntısını önler. Yalnızca ilk satır tutulur.

    Tırnaklı bir ad gönderilen SQL'de ya da bilinen adlarda geçiyorsa görünür kalır. Tanınmayan ilk tırnaktan son
    tırnağa kadar her şey gizlenir: hücredeki metin de tırnak içerebilir (`'Ankara'da oturan ...'`, #57). Tırnaktan
    sonra gelen metin de yalnızca bilinen hata sözcüklerinden oluşuyorsa kalır; böylece satır sonu ya da kesilme
    yüzünden kapanmayan bir değer dışarıda kalmaz."""
    orig = getattr(err, "orig", None) or err
    inner = getattr(orig, "message", None)
    name = None
    if isinstance(inner, str) and inner.strip():
        # Trino vb. sürücüler tüm mesajı message="..." içinde verir; tırnak kuralı onu
        # bütünüyle gizlemesin diye iç mesaj alınır (örn. "PERMISSION_DENIED: Access Denied: ...")
        name = getattr(orig, "error_name", None)
        msg = (f"{name}: " if isinstance(name, str) else "") + inner.strip().splitlines()[0]
    elif _is_odbc_args(getattr(orig, "args", ())):
        # pyodbc: args = (SQLSTATE, "[42S02] [Microsoft]...Invalid object name 'x'. (208)"). str()
        # bu demetin repr'idir; tırnak kuralı mesajın tamamını gizlemesin diye metin alınır.
        msg = orig.args[1].strip().splitlines()[0]
    else:
        msg = str(orig).strip().splitlines()[0] if str(orig).strip() else type(err).__name__
    if name in _VALUE_ERRORS:
        start = len(name) + 2                        # "<hata adı>: "
        if m := _TRINO_LINE.match(msg, start):       # yalnızca başta: değerin içinde de geçebilir
            start = m.end()
        cut = msg.find(":", start) + 1
    else:
        cut = m.end() if (m := _UNQUOTED_VALUE.search(msg)) else 0
    if cut:
        return _hide_unknown(msg[:cut], submitted_sql, known_names)[:480] + " <gizli>"
    return _hide_unknown(msg, submitted_sql, known_names)[:500]


def _hide_unknown(msg: str, submitted_sql: str, known_names: set[str] | None) -> str:
    sql_l = submitted_sql.lower()
    known = {n.lower() for n in (known_names or set())}
    allowed = _TEMPLATE_WORDS | set(_WORD.findall(sql_l)) | {w for n in known for w in _WORD.findall(n)}
    quotes = [m.start() for m in _QUOTE.finditer(msg) if m.group(1)]

    def is_known(s: str) -> bool:
        s = s.lower()
        return bool(s) and (s in sql_l or s in known or (
            "." in s and all(p and (p in sql_l or p in known) for p in s.split("."))))

    def is_template(s: str) -> bool:
        return not re.search(r"\d{6}", s) and all(w.lower() in allowed for w in _WORD.findall(s))

    k = 0
    while k < len(quotes):
        i = quotes[k]
        j = quotes[k + 1] if k + 1 < len(quotes) else -1
        after = quotes[k + 2] if k + 2 < len(quotes) else len(msg)
        if (msg[i] in "\"'" and j > 0 and msg[j] == msg[i] and is_known(msg[i + 1:j])
                and is_template(msg[j + 1:after])):
            k += 2
            continue
        tail = msg[quotes[-1] + 1:] if quotes[-1] > i else ""
        return f"{msg[:i]}{msg[i]}<gizli>{msg[i]}{tail if is_template(tail) else ''}"
    return msg
