"""SQL guard: ajanın yazdığı sorgunun yalnızca TOPLU (aggregate) sonuç döndürmesini
ve PII kolonlarının değerlerini sızdıramamasını garanti etmeye çalışır.

Kurallar (özet):
  1. Tek ifade, yalnızca SELECT. DML/DDL/SELECT INTO/komut yasak.
  2. En dış SELECT: GROUP BY yok, * yok, pencere fonksiyonu yok, UNION yok.
     Her kolon referansı izinli bir toplama fonksiyonunun (COUNT/SUM/AVG/MIN/MAX/...)
     içinde olmalı -> sonuç her zaman tek satır.
  3. Projeksiyondaki skaler alt sorgular da aynı kurallarla doğrulanır.
  4. PII kolonları (ad deseni veya açık liste) yalnızca şu bağlamlarda kullanılabilir:
     COUNT(...) / COUNT(DISTINCT ...) / APPROX_DISTINCT argümanı, IS [NOT] NULL,
     kolon = kolon / kolon <> kolon (join; <, > gibi sıralama karşılaştırması yok), GROUP BY, PARTITION BY, LENGTH(...),
     satır kaynağı olan iç sorgunun projeksiyonu (alias'ı da PII sayılır). Literal ile karşılaştırma,
     LIKE/IN/BETWEEN, MIN/MAX, ORDER BY (konumla `ORDER BY 2` dahil), fonksiyon içine sarma YASAK.
     PII'ye dokunan sorguda satırların geliş sırasına bağlı seçim de yasak (LIMIT, ROW_NUMBER, ANY_VALUE ...).
  4b. PII değerinin ad takibinden çıkabildiği yollar kapalıdır:
     - PII döndüren alt sorgu yalnızca FROM/JOIN/CTE/EXISTS içinde; değer olarak (skaler, IN, ANY, ARRAY) yasak (#50);
     - PII = PII karşılaştırmasında iki taraf da kaynağına kadar çözülür ve gerçek bir PII kolonu olmalıdır;
       NATURAL JOIN yasak (#51);
     - tüm satır başvurusu (PostgreSQL m::text, (m).kolon, m.to_jsonb) ve COUNT dışında '*' yasak (#52);
     - tablo, CTE başvurusu ve parantezli join üzerinde kolon takma ad listesi (t AS m(a, b)) yasak (#53).
  5. Yalnızca izinli şemalardaki tablolar; tehlikeli fonksiyonlar yasak.
  6. Oracle'a özgü (ad çözümlemesi guard'ın göremediği nesnelere kayabildiği için varsayılan ret):
     - paket/şema nitelikli fonksiyon çağrısı (DBMS_*, UTL_*, kullanıcı paketi) yalnızca
       allowed_qualified_functions listesindeyse; parantezsiz paket üyesi / sıra (x.NEXTVAL) yasak;
     - tablo@dblink, fonksiyon@dblink yasak;
     - şema sınırı varken şemasız ad varsayılan şemayla nitelenerek gönderilir (genel eş anlamlıya
       çözülemez); şemasız sözlük görünümleri (ALL_*, USER_*, DBA_* ...) reddedilir.
  6b. Fonksiyonlar (run_check, ifade çalışır; #38): sqlglot'un tanımadığı fonksiyon (exp.Anonymous) yalnızca
     yerleşik izin listesinde (BUILTIN_FUNCTIONS) ya da allowed_functions'ta ise; oturum/sunucu bilgisi
     döndüren düğümler (CURRENT_USER, VERSION(), CURRENT_DATABASE ...), @@değişkenler ve parantezsiz
     sözde kolonlar (Oracle USER/UID/SESSIONTIMEZONE ...) reddedilir.
  7. Şemasız adlar (şema sınırı varken): PostgreSQL ve SQL Server'da da varsayılan şemayla nitelenir
     (pg_catalog / search_path / dbo'ya çözülemez). Şemasız pg_* (PostgreSQL), uyumluluk görünümleri
     ve geçici tablolar (SQL Server), sqlite_* / pragma_* (SQLite) reddedilir.

Bu katman tek başına güvenlik sınırı DEĞİLDİR: DB kullanıcısının salt-okunur olması,
PII kolonlarına GRANT verilmemesi/maskeli view kullanılması ve çıkış maskelemesi ile
birlikte derinlemesine savunma sağlar.
"""
from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime

import sqlglot
from sqlglot import exp
from sqlglot.dialects.dialect import Dialect
from sqlglot.dialects.oracle import Oracle
from sqlglot.tokens import TokenType


class GuardViolation(Exception):
    """pii_column: ret bir PII kolonunun kullanımından kaynaklanıyorsa adı (izinli kullanımlar bununla gösterilir)."""

    def __init__(self, message: str, pii_column: str | None = None):
        super().__init__(message)
        self.pii_column = pii_column


def allowed_pii_uses(column: str) -> list[str]:
    """Reddedilen PII kolonuyla run_check'te yapılabilecekler (arayüzde ve ret yanıtında gösterilir)."""
    return [f"COUNT({column})", f"COUNT(DISTINCT {column})", f"{column} IS NULL", f"LENGTH({column})", f"GROUP BY {column}"]


class _OracleGenerator(Oracle.Generator):
    """sqlglot Oracle'da da EXCEPT yazar; EXCEPT 21c ile geldi, MINUS her sürümde geçerlidir (#61)."""

    def set_operation(self, expression: exp.SetOperation) -> str:
        sql = super().set_operation(expression)
        return sql.replace("EXCEPT", "MINUS", 1) if isinstance(expression, exp.Except) else sql


def to_sql(tree: exp.Expression, dialect: str) -> str:
    """Veritabanına GİDECEK metin. Çalıştırılan ya da derlenen her ifade buradan geçmelidir."""
    if dialect == "oracle":
        return _OracleGenerator(dialect=Dialect.get_or_raise(dialect)).generate(tree)
    return tree.sql(dialect=dialect)


def _cls(*names: str) -> tuple[type, ...]:
    """sqlglot sınıfları. Olmayan ad hata verir: sessizce atlansaydı sınıfı yeniden adlandıran bir sqlglot sürümünde
    ilgili ret kuralı iz bırakmadan kalkardı (#66)."""
    missing = [n for n in names if not isinstance(getattr(exp, n, None), type)]
    if missing:
        raise ImportError(f"sqlglot {sqlglot.__version__} içinde olmayan ifade sınıfı: {', '.join(missing)}. "
                          "Guard kuralları bu sınıflara dayanır; pyproject.toml'daki sqlglot aralığını kurun.")
    return tuple(getattr(exp, n) for n in names)


ALLOWED_OUTER_AGGS = _cls(
    "Count", "Sum", "Avg", "Min", "Max", "Stddev", "StddevPop", "StddevSamp",
    "Variance", "VariancePop", "ApproxDistinct", "CountIf",
)
VALUE_OUTER_AGGS = _cls(
    "Sum", "Avg", "Min", "Max", "Stddev", "StddevPop", "StddevSamp",
    "Variance", "VariancePop",
)
PII_SAFE_AGGS = _cls("Count", "ApproxDistinct")
FORBIDDEN_NODES = _cls(
    "Insert", "Update", "Delete", "Create", "Drop", "Alter", "Merge", "Command",
    "Into", "TruncateTable", "Grant", "Use", "Set", "Copy", "LoadData",
)
FORBIDDEN_EXPLAIN_NODES = _cls(
    "Drop", "Alter", "Command", "Into", "TruncateTable", "Grant", "Use", "Set",
    "Copy", "LoadData",
)
DML_NODES = _cls("Insert", "Update", "Delete", "Merge")
# Ajanın SQL'e kendi yazdığı değerler (validate_sql plan_probe_reason): sabitler, VALUES, parametreler
VALUE_SOURCE_NODES = _cls(
    "Literal", "HexString", "BitString", "ByteString", "RawString", "National", "UnicodeString",
    "Values", "Placeholder", "Parameter", "SessionParameter",
)
LITERAL_COMPARE = _cls("EQ", "NEQ", "GT", "GTE", "LT", "LTE", "NullSafeEQ", "NullSafeNEQ")
# PII kolonu = PII kolonu karşılaştırmasında yalnızca eşitlik/eşitsizlik: <, >, <=, >= ile self-join
# bir kişinin sırasını (rank) ve dolayısıyla değerini daraltmaya yarar.
# Aynı pencerede eşit sıradaki satırlara aynı değeri veren fonksiyonlar (ROWS çerçevesi yoksa); gerisi
# (ROW_NUMBER, LAG, FIRST_VALUE, NTILE ...) satırların geliş sırasına bağlıdır
TIE_SAFE_WINDOW = _cls("Count", "ApproxDistinct", "Sum", "Avg", "Min", "Max", "Stddev", "StddevPop", "StddevSamp",
                       "Variance", "VariancePop", "Rank", "DenseRank", "PercentRank", "CumeDist")
# Sonucu satırların geliş sırasına bağlı toplama fonksiyonları
ORDER_DEPENDENT_AGGS = _cls("AnyValue", "First", "Last", "FirstValue", "LastValue", "NthValue", "ArrayAgg",
                            "GroupConcat", "ArgMax", "ArgMin")
# Satır sırasından bağımsız sayılan toplamalar; ancak girdileri aşağıdaki sınırlara uyarsa (_check_order_exact)
SUMMING_AGGS = _cls("Sum", "Avg", "Stddev", "StddevPop", "StddevSamp", "Variance", "VariancePop")
EXTREME_AGGS = _cls("Min", "Max")
# Toplamın girdisi bu büyüklüğü aşamaz: altında tamsayı toplamı hem int64'te hem double'da kesindir, sıra fark etmez.
# Kolonun kendi büyüklüğü bilinmez; COLUMN_MAGNITUDE temsilidir.
MAX_MAGNITUDE = 1e15
COLUMN_MAGNITUDE = 1e4
# Değeri tek girdisinden gelen, girdi eşitse sonucu da eşit olan fonksiyonlar
SHAPE_KEEPING = _cls("Paren", "Alias", "Neg", "Pos", "Round", "Abs", "Ceil", "Floor", "Cast", "TryCast",
                      "FirstValue", "LastValue", "Lag", "Lead")
SMALL_FUNCS = _cls("Count", "ApproxDistinct", "CountIf", "Length", "DateDiff", "Extract", "Year", "Month", "Day",
                   "RowNumber", "Rank", "DenseRank", "Predicate", "Connector", "Not", "Boolean", "Null")
TEXT_AND_DATE_FUNCS = _cls("Upper", "Lower", "Trim", "Substring", "Left", "Right", "DateTrunc", "TimestampTrunc", "Date",
                           "TsOrDsToDate", "TsOrDsToTimestamp", "TimeToStr", "ToChar", "Trunc")
# EXISTS / IN alt sorgusunda satır atlanınca fark yaratmayan, yani çalışırken hata veremeyen düğümler
NEVER_FAILS = _cls("Count", "ApproxDistinct", "CountIf", "Min", "Max", "Length", "Coalesce", "Nullif", "Case", "If",
                   "Upper", "Lower", "Trim", "Predicate", "Connector", "Not", "Neg", "Pos", "CurrentDate",
                   "CurrentTimestamp", "RowNumber", "Rank", "DenseRank")
PII_JOIN_COMPARE = _cls("EQ", "NEQ", "NullSafeEQ", "NullSafeNEQ")
# Tablo takma adının tüm satırı değer olarak verMEDİĞİ lehçeler (#52). Listede olmayan lehçede niteleyicisiz
# kolon adı kaynak adıyla aynıysa reddedilir.
NO_WHOLE_ROW_REFERENCE = {"oracle", "tsql", "trino", "mysql", "sqlite"}
# PostgreSQL işlevsel yazım: `m.to_jsonb`, `m` satırında böyle bir kolon yoksa to_jsonb(m) çağrısıdır (#52).
# Satır (record) kabul eden yerleşik fonksiyonlar; json_data gibi gerçek kolon adları etkilenmesin diye tam ad.
ROW_FUNCTION_ATTRIBUTES = frozenset("""
to_json to_jsonb row_to_json json_build_array json_build_object jsonb_build_array jsonb_build_object
json_agg jsonb_agg json_agg_strict jsonb_agg_strict array_agg any_value min max concat quote_literal quote_nullable
record_out record_send hash_record hstore
""".split())
# Değer agregatı içinde "koşullu seçim" yapan düğümler (run_check_min_rows için)
CONDITIONAL_NODES = _cls("Case", "If", "Nullif", "Predicate", "Connector", "Not")
DANGEROUS_FUNC = re.compile(
    r"^(?:pg_|lo_|dblink|xp_|sp_|openrowset|opendatasource|openquery|load_file|"
    r"sys_exec|sys_eval|benchmark|sleep|waitfor|utl_|dbms_|current_setting|set_config|"
    r"query_to_xml|table_to_xml|http_)|"
    r"^(?:ascii|unicode|codepoint|ord|to_utf8|from_utf8|to_hex|hex|to_base64|"
    r"from_base64|to_base64url|encode|rawtohex|"
    # Metni karakter indeksine (sayıya) çeviren arama fonksiyonları: sayısal sonuç metin
    # gizlemesinden geçer, sabit bir alfabe içinde arama ile karakter karakter metin çıkarılabilir.
    r"str_position|instr|strpos|position|locate|charindex|patindex|find_in_set|"
    r"regexp_instr|regexp_position)$",
    re.IGNORECASE,
)


# ---------- Fonksiyon izin listesi (run_check; #38) ----------
# sqlglot'un kendi düğümüne çevirdiği fonksiyonlar (Length, Coalesce, DateDiff ...) bu listeye gerekmez; burada
# yalnızca sqlglot'un bazı lehçelerde tanımadığı (exp.Anonymous olarak bıraktığı), veri kalitesi kontrollerinde
# yaygın YERLEŞİK fonksiyonlar vardır. Lehçeden bağımsız tek küme: aynı adlı yerleşik fonksiyon her motorda
# zararsızdır. Oturum/sunucu bilgisi döndürenler (SYS_CONTEXT, USERENV, DB_NAME, HOST_NAME, SUSER_*, APP_NAME,
# SERVERPROPERTY, inet_server_addr ...), bayt uzunluğu (DATALENGTH, #34) ve kuruluma özgü kullanıcı
# fonksiyonları bilerek dışarıdadır; yönetici database.allowed_functions ile ekler.
BUILTIN_FUNCTIONS = frozenset("""
abs ceil ceiling floor round trunc truncate mod sign sqrt power exp ln log log10 square greatest least
nvl nvl2 nullif coalesce isnull ifnull iif decode choose
length len char_length character_length lengthb octet_length
upper lower initcap trim ltrim rtrim btrim lpad rpad replace translate substr substring left right reverse
concat concat_ws replicate repeat stuff split_part
regexp_like regexp_replace regexp_substr regexp_count regexp_extract regexp_matches regexp_match
to_char to_number to_date to_timestamp to_timestamp_tz validate_conversion try_convert try_parse try_cast try
isnumeric isdate isfinite format date_format date_parse
sysdate systimestamp current_date current_timestamp localtimestamp getdate getutcdate sysdatetime now
add_months months_between last_day next_day eomonth extract date_part date_trunc datepart datename
datediff datediff_big dateadd date_diff date_add age make_date datefromparts justify_days
count_big stdev stdevp var varp stddev_samp stddev_pop var_samp var_pop variance median
percentile_cont percentile_disc approx_distinct approx_percentile count_if bool_and bool_or every
num_nulls num_nonnulls cardinality
""".split())
# Oturum, kullanıcı, veritabanı ve sunucu bilgisi döndüren sqlglot düğümleri (zaman/tarih hariç)
_TIME_NODES = {"CurrentDate", "CurrentDatetime", "CurrentTime", "CurrentTimestamp", "CurrentTimestampLTZ"}
_cls(*_TIME_NODES)
# Bilinenler adıyla istenir; Current* taraması yeni sürümde eklenenleri de kapsar.
SESSION_INFO_NODES = tuple({
    *_cls("SessionUser", "SessionParameter", "Parameter", "DatabaseProperty", "CatalogProperty",
          "CurrentUser", "CurrentRole", "CurrentDatabase", "CurrentCatalog", "CurrentSchema", "CurrentSchemas",
          "CurrentVersion", "CurrentSession", "CurrentTimezone", "CurrentPath"),
    *(c for n, c in vars(exp).items() if n.startswith("Current") and n not in _TIME_NODES
      and isinstance(c, type) and issubclass(c, exp.Expression))})
# Parantezsiz yazılınca kolon gibi ayrıştırılan, oturum/sunucu bilgisi döndüren sözde kolonlar.
# Yalnızca niteleyicisiz ve tırnaksız yazımda; sorguda aynı adlı bir alias tanımlıysa kolon sayılır.
SESSION_PSEUDO_COLUMNS = {
    "oracle": {"user", "uid", "sessiontimezone", "dbtimezone", "ora_database_name"},
    "postgres": {"user"},
    "tsql": {"user"},
}


# ---------- Oracle ----------
# Paket niteleyicisi: parantezsiz üye (DBMS_RANDOM.RANDOM) kolon başvurusu gibi ayrıştırılır.
ORACLE_PACKAGE_QUALIFIER = re.compile(r"^(?:dbms_|utl_)", re.IGNORECASE)
# Şemasız yazıldığında genel eş anlamlı (public synonym) üzerinden SYS'e çözülen sözlük görünümleri.
# Liste tam DEĞİLDİR ve güvenlik buna dayanmaz: şemasız adlar ayrıca varsayılan şemayla nitelenir
# (check_tables). Bu desen yalnızca bilinen adlar için açık bir ret nedeni verir.
ORACLE_DICTIONARY = re.compile(
    r"^(?:all|user|dba|cdb)_|"
    r"^(?:dict|dictionary|dict_columns|cat|tab|tabs|cols|obj|ind|syn|seq|clu|"
    r"session_privs|session_roles|session_context|role_sys_privs|role_tab_privs|role_role_privs|"
    r"nls_session_parameters|nls_database_parameters|nls_instance_parameters|"
    r"global_name|database_properties|database_compatible_level|product_component_version|"
    r"table_privileges|column_privileges|resource_cost|recyclebin|plan_table)$",
    re.IGNORECASE,
)
# ---------- Şemasız adlar (PostgreSQL, SQL Server, SQLite) ----------
# Şemasız adı varsayılan şemanın DIŞINA da çözen lehçeler: Oracle (genel eş anlamlılar), PostgreSQL
# (pg_catalog arama yolunda örtük olarak ilk sıradadır; search_path'teki diğer şemalar), SQL Server
# (dbo'ya geri düşer). Şema sınırı varken bu lehçelerde şemasız ad varsayılan şemayla nitelenir.
# Trino ve MySQL şemasız adı yalnızca oturum şemasında çözer; nitelenmez.
PIN_UNQUALIFIED = {"oracle", "postgres", "tsql"}
# Aşağıdaki desenler açık bir ret nedeni içindir; PostgreSQL'de güvenlik nitelemeye dayanır.
POSTGRES_CATALOG = re.compile(r"^pg_", re.IGNORECASE)
# SQL Server uyumluluk görünümleri: şema öneki ne olursa olsun (dbo.sysobjects) sistem kataloğunu
# gösterir; niteleme bunları kesmez, bu yüzden ad önekten bağımsız reddedilir.
TSQL_COMPAT_VIEWS = frozenset("""
    sysaltfiles syscacheobjects syscharsets syscolumns syscomments sysconfigures sysconstraints
    syscurconfigs syscursorcolumns syscursorrefs syscursors syscursortables sysdatabases sysdepends
    sysdevices sysfilegroups sysfiles sysforeignkeys sysfulltextcatalogs sysindexes sysindexkeys
    syslanguages syslockinfo syslocks syslogins sysmembers sysmessages sysobjects sysoledbusers
    sysopentapes sysperfinfo syspermissions sysprocesses sysprotects sysreferences sysremotelogins
    sysservers systypes sysusers""".split())
# SQLite: şema tabloları her veritabanında vardır (main.sqlite_master dahil); pragma_* tablo değerli
# fonksiyonları parantezsiz de çağrılır; dbstat sanal tablosu sayfa düzeyinde bilgi verir.
SQLITE_SYSTEM = re.compile(r"^(?:sqlite_|pragma_)|^dbstat$", re.IGNORECASE)
_PLAIN_LOWER_IDENT = re.compile(r"^[a-z_][a-z0-9_]*$")
_PLAIN_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# Rand -> DBMS_RANDOM.VALUE(...) gibi: üretilen SQL'de fonksiyon adı nitelikli mi?
_RENDERED_QUALIFIED_CALL = re.compile(r"\s*([A-Za-z_][\w$#]*(?:\s*\.\s*[A-Za-z_][\w$#]*)+)\s*\(")


def _dot_chain(node: exp.Expression) -> list[exp.Expression]:
    """a.b.c(...) -> [a, b, c(...)]"""
    if isinstance(node, exp.Dot):
        return _dot_chain(node.this) + _dot_chain(node.expression)
    return [node]


def _part_name(node: exp.Expression) -> str:
    if isinstance(node, exp.Anonymous):
        return str(node.this)
    if isinstance(node, exp.Func):
        return node.sql_name()
    if isinstance(node, exp.Column):
        return ".".join(p.name for p in node.parts)
    return node.name or "?"


@dataclass
class GuardResult:
    sql: str                       # hedef lehçede normalize edilmiş SQL
    string_literals: set[str] = field(default_factory=set)
    tables: list[str] = field(default_factory=list)
    has_value_aggs: bool = False
    has_from: bool = False
    tree: exp.Select | None = None


def _strip_marks(s: str) -> str:
    """Harf işaretlerini kaldırır: ş -> s, İ -> I, ı -> i, é -> e. Görünmez karakterler de atılır."""
    return "".join(c for c in unicodedata.normalize("NFKD", s.replace("ı", "i")) if unicodedata.category(c)[0] not in "MC")


def fold_name(name: str) -> str:
    """Adın yazım farklarından arınmış biçimi (Türkçe harf, aksan, büyük/küçük harf, uçtaki boşluk)."""
    return _strip_marks(name).lower().strip()


def _pii_name_forms(name: str) -> set[str]:
    """PII karşılaştırmasında denenen biçimler: ham, sadeleştirilmiş ve ayraçları `_` yapılmış."""
    folded = fold_name(name)
    return {name.lower(), folded, re.sub(r"[^a-z0-9]+", "_", folded).strip("_")}


def _compile_pii_pattern(pattern: str) -> list[re.Pattern]:
    """Deseni yazıldığı gibi ve Türkçe harfleri sadeleştirilmiş olarak derler ("(?i)ücret" UCRET'i de bulsun)."""
    res = [re.compile(pattern)]
    if (folded := _strip_marks(pattern)) != pattern:
        try:
            res.append(re.compile(folded))
        except re.error:                             # ör. [z-ş] sadeleşince geçersiz aralık olur
            pass
    return res


class SqlGuard:
    def __init__(self, dialect: str, pii_patterns: list[str], pii_columns: list[str],
                 allowed_schemas: list[str], default_schema: str | None,
                 allowed_catalogs: list[str] | None = None,
                 allowed_qualified_functions: list[str] | None = None,
                 allowed_functions: list[str] | None = None):
        self.dialect = dialect
        self._dialect_key = (dialect or "").lower()
        self.oracle = self._dialect_key == "oracle"
        # Şemasız ad varsayılan şemayla nitelenir mi? (yalnızca şema sınırı varken uygulanır)
        self.pin_unqualified = self._dialect_key in PIN_UNQUALIFIED
        # Oracle: izinli nitelikli fonksiyonlar, tam adıyla (ör. dwh.pkg_dq.temizle)
        self.allowed_qualified_functions = {f.lower() for f in (allowed_qualified_functions or [])}
        # Yerleşik izin listesine ek (kuruluma özgü fonksiyonlar; şemasız ya da nitelikli tam ad)
        self.allowed_functions = {f.lower() for f in (allowed_functions or [])}
        self.allowed_catalogs = {c.lower() for c in (allowed_catalogs or [])}
        self.pii_res = [r for p in pii_patterns for r in _compile_pii_pattern(p)]
        # Açık listedeki kolonlar (schema.tablo.kolon) -> SQL'de yalnızca ada göre eşlenir (temkinli)
        self.pii_names = {f for c in pii_columns for f in _pii_name_forms(c.split(".")[-1]) if f}
        self.pii_qualified = {c.lower() for c in pii_columns}
        self.allowed_schemas = {s.lower() for s in allowed_schemas}
        self.default_schema = (default_schema or "").lower() or None
        self._default_schema_raw = default_schema or None      # niteleme için: yazıldığı gibi

    # ---------- PII sınıflandırma ----------
    def is_pii_name(self, name: str) -> bool:
        """Ad PII listesinde ya da desenlerinde mi? `MAAŞ`, `Doğum Tarihi` gibi yazımlar ASCII karşılığıyla aynı
        sayılır (#55); biçimlerden birinin eşleşmesi yeter."""
        return any(n in self.pii_names or any(r.search(n) for r in self.pii_res) for n in _pii_name_forms(name))

    def is_pii_column(self, schema: str | None, table: str, column: str) -> bool:
        q = f"{(schema or '').lower()}.{table.lower()}.{column.lower()}"
        return q in self.pii_qualified or self.is_pii_name(column)

    # ---------- ana giriş ----------
    def check(self, sql: str) -> GuardResult:
        try:
            statements = [s for s in sqlglot.parse(sql, read=self.dialect) if s is not None]
        except sqlglot.errors.ParseError as e:
            raise GuardViolation(f"SQL ayrıştırılamadı: {str(e).splitlines()[0]}")
        if len(statements) != 1:
            raise GuardViolation("Tam olarak bir SQL ifadesi gönderilmeli.")
        tree = statements[0]

        for node in tree.walk():
            if isinstance(node, FORBIDDEN_NODES):
                raise GuardViolation(f"Yasak ifade türü: {type(node).__name__} (yalnızca SELECT).")
        if not isinstance(tree, exp.Select):
            raise GuardViolation(
                f"En dış ifade SELECT olmalı (gelen: {type(tree).__name__}). UNION vb. desteklenmez; "
                "farkları skaler alt sorgularla hesaplayın.")

        self._check_recursive_cte(tree)
        self._check_dblink(tree)
        self._check_functions(tree, strict=True)
        tables = self.check_tables(tree)
        if tree.find(exp.Values):
            raise GuardViolation("VALUES ifadesi izinli değil.")
        self._check_no_select_star(tree)
        self._check_whole_row_references(tree)
        self._check_column_alias_lists(tree)
        pii = self._collect_pii_names(tree)
        if pii:
            self._check_spelling_twins(tree)
            self._check_engine_names(tree)
        self._check_membership_oracles(tree, pii)
        self._check_pii_usage(tree, pii)
        self._check_order_by_position(tree, pii)
        self._check_row_order(tree, pii)
        self._check_aggregate_select(tree, outermost=True)
        self._check_function_allowlist(tree)     # en sonda: daha özgül ret nedenleri önce gelsin

        literals = {lit.this for lit in tree.find_all(exp.Literal) if lit.is_string}
        has_val = any(isinstance(a, VALUE_OUTER_AGGS) for a in tree.find_all(exp.AggFunc))
        has_from = self._has_row_source(tree)
        return GuardResult(
            sql=to_sql(tree, self.dialect),
            string_literals=literals,
            tables=tables,
            has_value_aggs=has_val,
            has_from=has_from,
            tree=tree,
        )

    def check_explain_safety(self, tree: exp.Expression) -> None:
        """validate_sql (EXPLAIN) için tehlikeli ifadeleri ve iç DML'leri reddeder."""
        for node in tree.walk():
            if isinstance(node, FORBIDDEN_EXPLAIN_NODES):
                raise GuardViolation(f"EXPLAIN için yasak ifade türü: {type(node).__name__}.")
            if node is not tree and isinstance(node, DML_NODES) and not self._is_merge_action(node, tree):
                raise GuardViolation(
                    f"Alt sorgu / CTE içinde DML izinli değil: {type(node).__name__}."
                )
        self._check_recursive_cte(tree)
        self._check_dblink(tree)
        self._check_functions(tree)
        self.check_tables(tree)

    @staticmethod
    def _is_merge_action(node: exp.Expression, tree: exp.Expression) -> bool:
        """Kökteki MERGE'ün WHEN ... THEN UPDATE/INSERT dalı mı? (#32) Bunlar MERGE'ün kendi eylemidir,
        iç içe DML değildir. USING alt sorgusu, CTE ya da dalın kendi içindeki alt sorgular bu yola
        girmez: oradaki DML düğümünün ebeveyni kök MERGE'ün WHEN dalı değildir."""
        when = node.parent
        return (isinstance(tree, exp.Merge) and node.arg_key == "then"
                and isinstance(when, exp.When) and isinstance(when.parent, exp.Whens)
                and when.parent.parent is tree and when.parent.arg_key == "whens")

    def plan_probe_reason(self, tree: exp.Expression) -> str | None:
        """validate_sql planının döndürülmemesi gerekiyorsa nedenini, gerekmiyorsa None döndürür.

        Plan, tahminler ayıklansa da istatistiğe göre şekil değiştirir (Index Scan / Seq Scan,
        MySQL'de 'no matching row in const table'): PII kolonuyla ajanın yazdığı bir değer aynı
        ifadedeyse planın biçimi o değerin tabloda olup olmadığını ele verebilir. Kural temkinlidir:
        PII adına uyan herhangi bir ad (kolon, alias, USING) ve herhangi bir sabit birlikte geçerse
        plan dönmez; derleme sonucu (OK/HATA) yine döner."""
        if not any(self.is_pii_name(i.name) for i in tree.find_all(exp.Identifier) if i.name):
            return None
        if tree.find(*VALUE_SOURCE_NODES) is None:
            return None
        return ("İfadede PII kolonu ile sabit bir değer birlikte geçiyor; planın biçimi o değerin "
                "tabloda olup olmadığını ele verebileceği için plan döndürülmedi.")

    # ---------- kural uygulamaları ----------
    @staticmethod
    def _check_recursive_cte(tree: exp.Expression) -> None:
        for w in tree.find_all(exp.With):
            if w.args.get("recursive"):
                raise GuardViolation("WITH RECURSIVE izinli değil (kaynak tüketimi sınırı).")

    @staticmethod
    def _check_no_select_star(tree: exp.Expression) -> None:
        """İç ve dış SELECT projeksiyonlarında '*' kullanımını engeller (COUNT(*) hariç).
        CTE / alt sorguda 'SELECT *' + TableAlias ile PII kolonlarını yeniden adlandırarak
        izlemeyi atlatma girişimlerini kapatır."""
        for sel in tree.find_all(exp.Select):
            for proj in sel.expressions:
                if isinstance(proj, exp.Star) or (
                        isinstance(proj, exp.Column) and isinstance(proj.this, exp.Star)):
                    raise GuardViolation(
                        "İç veya dış SELECT ifadelerinde '*' kullanılamaz (PII takibini korur); "
                        "kolonları açıkça yazın."
                    )

    def _check_functions(self, tree: exp.Expression, strict: bool = False) -> None:
        """strict=True: run_check (ifade ÇALIŞIR). strict=False: validate_sql (ifade yalnızca derlenir)."""
        for f in tree.find_all(exp.Func):
            name = f.this if isinstance(f, exp.Anonymous) else f.sql_name()
            if isinstance(name, str) and DANGEROUS_FUNC.match(name):
                raise GuardViolation(f"Fonksiyon izinli değil: {name}")
        if self.oracle:
            self._check_oracle_qualified_names(tree, strict)

    def _check_function_allowlist(self, tree: exp.Expression) -> None:
        """Yalnızca run_check (#38; validate_sql ifadeyi çalıştırmaz): yasak listesi yeni ya da kuruluma özgü fonksiyonları bilemez. sqlglot'un tanımadığı
        fonksiyon yalnızca izin listesindeyse çalışır; oturum/sunucu bilgisi döndüren düğümler, @@değişkenler
        ve sözde kolonlar reddedilir. Döndürdükleri metin gizlense de COUNT(*) ... WHERE SUBSTR(f(), 1, 1) = 'x'
        ile karakter karakter yoklanabilirler; kullanıcı fonksiyonu ise guard'ın göremediği işi yapar."""
        hint = " (Yönetici: database.allowed_functions)"
        for node in tree.find_all(*SESSION_INFO_NODES):
            raise GuardViolation(
                f"Oturum ya da sunucu bilgisi döndüren ifade izinli değil: {node.sql(dialect=self.dialect)}. "
                "run_check yalnızca tablo verisi üzerinde toplu sonuç döndürür.")
        for f in tree.find_all(exp.Anonymous):
            if isinstance(f.parent, exp.Dot):
                if self.oracle:
                    continue                      # Oracle: nitelikli çağrılar allowed_qualified_functions ile
                top = f.parent
                while isinstance(top.parent, exp.Dot):
                    top = top.parent
                name = ".".join(_part_name(c) for c in _dot_chain(top)).lower()
                if name in self.allowed_functions or name in self.allowed_qualified_functions:
                    continue
                raise GuardViolation(f"Nitelikli fonksiyon çağrısı izinli değil: {name}.{hint}")
            name = str(f.this).lower()
            if name in BUILTIN_FUNCTIONS or name in self.allowed_functions:
                continue
            raise GuardViolation(
                f"Fonksiyon izin listesinde değil: {f.this}. Oturum/sunucu bilgisi döndüren ve kuruluma özgü "
                f"fonksiyonlar run_check'te kapalıdır; veri kalitesi için yerleşik fonksiyonları kullanın.{hint}")
        pseudo = SESSION_PSEUDO_COLUMNS.get(self._dialect_key)
        if pseudo:
            aliases = {a.alias.lower() for a in tree.find_all(exp.Alias)}
            aliases |= {c.name.lower() for ta in tree.find_all(exp.TableAlias) for c in ta.args.get("columns") or []}
            for col in tree.find_all(exp.Column):
                ident = col.this
                if (not col.table and isinstance(ident, exp.Identifier) and not ident.quoted
                        and ident.name.lower() in pseudo and ident.name.lower() not in aliases):
                    raise GuardViolation(
                        f"Oturum bilgisi döndüren sözde kolon izinli değil: {ident.name}. Aynı adlı gerçek bir "
                        "kolonsa tırnak içinde ya da tablo adıyla nitelenmiş yazın.")

    # ---------- Oracle: nitelikli adlar ----------
    def _check_dblink(self, tree: exp.Expression) -> None:
        """Oracle veritabanı bağlantıları: tablo@dblink, fonksiyon@dblink, sıra.NEXTVAL@dblink.

        sqlglot bağlantı adını tablo/fonksiyon adının içinde bırakır ('musteri@uzak') ya da boşluklu
        yazımda alias sayar ('dwh.musteri @uzak'); şema denetimi hiçbirini görmez. Denetim, veritabanına
        gidecek SQL'in token'ları üzerindedir: metin literal'i ve tırnaklı ad dışındaki her '@' reddedilir."""
        if not self.oracle:
            return
        for tok in Dialect.get_or_raise(self.dialect).tokenize(to_sql(tree, self.dialect)):
            if tok.token_type == TokenType.PARAMETER or (tok.token_type == TokenType.VAR and "@" in tok.text):
                raise GuardViolation(
                    f"Veritabanı bağlantısı (@dblink) izinli değil: {tok.text}. Yalnızca bu veritabanındaki "
                    "izinli şemalar sorgulanabilir.")

    def _check_oracle_qualified_names(self, tree: exp.Expression, strict: bool) -> None:
        """Oracle'da `a.b(...)` bir paket ya da başka şemanın fonksiyonudur; `a.b` ise kolon da olabilir,
        parantezsiz çağrılan paket fonksiyonu / sıra (DBMS_RANDOM.RANDOM, s.NEXTVAL) da.

        strict (run_check): varsayılan ret. Nitelikli çağrı yalnızca allowed_qualified_functions
        listesindeyse; nitelikli kolonun niteleyicisi kapsamdaki bir tablo/alias olmalı.
        strict değil (validate_sql; ifade çalışmaz): yalnızca yasak listesi (DBMS_*, UTL_* ...) uygulanır,
        ETL'in kendi paket çağrıları ve sıraları doğrulanabilir kalır."""
        calls: list[tuple[str, bool]] = []          # (tam ad, yalın `ad.ad.fonksiyon(...)` biçimi mi)
        for dot in tree.find_all(exp.Dot):
            if isinstance(dot.parent, exp.Dot):
                continue
            chain = _dot_chain(dot)
            plain = isinstance(chain[-1], exp.Func) and all(isinstance(c, exp.Identifier) for c in chain[:-1])
            calls.append((".".join(_part_name(c) for c in chain), plain))
        for f in tree.find_all(exp.Func):
            # sqlglot'un kendi düğümüne çevirdiği paket fonksiyonları (DBMS_RANDOM.VALUE -> Rand)
            if isinstance(f, exp.Anonymous) or isinstance(f.parent, exp.Dot):
                continue
            m = _RENDERED_QUALIFIED_CALL.match(f.sql(dialect=self.dialect))
            if m:
                calls.append((re.sub(r"\s+", "", m.group(1)), True))
        for name, plain in calls:
            if plain and name.lower() in self.allowed_qualified_functions:
                continue
            if strict:
                raise GuardViolation(
                    f"Nitelikli fonksiyon çağrısı izinli değil: {name}. Oracle'da paket ya da şema adıyla "
                    "çağrılan fonksiyonlar (DBMS_*, UTL_*, paket.fonksiyon) kapalıdır; yerleşik SQL "
                    "fonksiyonlarını kullanın. (Yönetici: database.allowed_qualified_functions)")
            if any(DANGEROUS_FUNC.match(part) for part in name.split(".")):
                raise GuardViolation(f"Fonksiyon izinli değil: {name}")
        for col in tree.find_all(exp.Column):
            quals = [p.name for p in col.parts[:-1]]
            if not quals:
                continue
            if any(ORACLE_PACKAGE_QUALIFIER.match(q) for q in quals):
                raise GuardViolation(f"Paket üyesi izinli değil: {col.sql(dialect=self.dialect)}")
            if strict and not self._qualifier_in_scope(col):
                raise GuardViolation(
                    f"'{col.sql(dialect=self.dialect)}' niteleyicisi bu kapsamdaki bir tablo ya da alias "
                    "değil. Oracle'da böyle bir ad parantezsiz çağrılan paket fonksiyonuna ya da sıraya "
                    "(NEXTVAL) çözülebilir; kolonları FROM'daki tablo adı ya da alias'ı ile niteleyin.")

    @staticmethod
    def _select_sources(sel: exp.Select) -> list[exp.Expression]:
        frm = sel.args.get("from_")
        out = [frm.this] if frm is not None else []
        out += [j.this for j in sel.args.get("joins") or []]
        out += list(sel.args.get("laterals") or [])
        return [s for s in out if s is not None]

    def _qualifier_in_scope(self, col: exp.Column) -> bool:
        """Kolonun niteleyicisi (t.kolon / şema.t.kolon), kolonu GÖREN bir SELECT'in FROM kaynağı mı?

        Dış sorgular yalnızca ilişkili (correlated) konumlardan görünür: WHERE/SELECT içindeki alt sorgu
        ya da LATERAL. Türetilmiş tablo (FROM (SELECT ...)) ve CTE gövdesi dış alias'ları görmez; aksi
        halde başka kapsamdaki bir alias ile paket adı gölgelenip denetim atlatılabilirdi."""
        quals = [p.name.lower() for p in col.parts[:-1]]
        if len(quals) > 2:
            return False
        child: exp.Expression = col
        node = col.parent
        while node is not None:
            if isinstance(node, exp.Select):
                for src in self._select_sources(node):
                    if self._source_matches(src, quals):
                        return True
            elif isinstance(node, exp.CTE):
                return False
            elif isinstance(node, (exp.From, exp.Join)) and isinstance(child, exp.Subquery):
                return False        # türetilmiş tablo (LATERAL, Lateral düğümüyle sarılıdır ve buraya düşmez)
            child, node = node, node.parent
        return False

    def _source_matches(self, src: exp.Expression, quals: list[str]) -> bool:
        if not isinstance(src, exp.Table):
            return len(quals) == 1 and src.alias_or_name.lower() == quals[0]
        alias = src.alias.lower()
        if len(quals) == 1:
            if quals[0] == (alias or src.name.lower()):
                return True
            return any(pv.alias.lower() == quals[0] for pv in src.args.get("pivots") or [] if pv.alias)
        # şema.tablo.kolon: yalnızca alias verilmemiş tabloda geçerlidir
        return not alias and quals == [(src.db or self.default_schema or "").lower(), src.name.lower()]

    def check_tables(self, tree: exp.Expression,
                     allowed_schemas_override: set[str] | None = None) -> list[str]:
        # Override verildiyse (token bazlı RBAC) BOŞ küme "hiçbir şema" demektir, "sınırsız" değil.
        restrict = allowed_schemas_override is not None or bool(self.allowed_schemas)
        eff_allowed = self.allowed_schemas if allowed_schemas_override is None else allowed_schemas_override
        out = []
        for t in tree.find_all(exp.Table):
            name = t.name.lower()
            schema = (t.db or "").lower()
            if not schema and self._is_cte_reference(t):
                continue
            if isinstance(t.this, exp.Func):
                raise GuardViolation(f"Tablo fonksiyonları izinli değil: {t.sql(dialect=self.dialect)}")
            if "$" in name:
                raise GuardViolation(
                    f"Metadata/sistem tablosu izinli değil: {t.name} (Iceberg $files/$manifests vb. kapalı)."
                )
            catalog = (t.catalog or "").lower()
            if catalog and catalog not in self.allowed_catalogs:
                # Üç parçalı ad (Trino catalog.schema.tablo): yalnızca açıkça izinli kataloglar.
                # Aynı adlı şema başka bir katalogda (ör. postgresql.dwh) olabilir.
                raise GuardViolation(
                    f"Katalog izinli değil: {catalog} — izinli: {sorted(self.allowed_catalogs) or '(yok)'}. "
                    "Kataloğu yazmadan schema.tablo biçimini kullanın.")
            eff = schema or self.default_schema
            if restrict:
                self._reject_system_name(t, name, schema)
                if not schema and self._is_dml_alias_target(t):
                    continue        # UPDATE t ... FROM tablo t: hedef bir alias, tablo adı değil
            if self.oracle and restrict and not schema:
                # Oracle şemasız adı önce oturumun geçerli şemasında, bulamazsa GENEL EŞ ANLAMLILARDA
                # arar (ALL_TABLES -> SYS.ALL_TABLES; müşteri ortamında başka şemadaki tablolar da olabilir).
                if name == "dual":
                    out.append("sys.dual")
                    continue
                if ORACLE_DICTIONARY.match(name):
                    raise GuardViolation(
                        f"Sistem sözlüğü görünümü izinli değil: {t.name}. Oracle'da şemasız ad genel eş "
                        "anlamlı (public synonym) üzerinden SYS'e çözülür. Tablo keşfi için list_tables / "
                        "describe_table araçlarını kullanın; bu ad izinli şemadaki bir tabloysa "
                        "schema.tablo biçiminde yazın.")
            if restrict and eff not in eff_allowed:
                raise GuardViolation(
                    f"Şema izinli değil: {eff or '(şemasız)'} — izinli: {sorted(eff_allowed)}")
            if self.pin_unqualified and restrict and not schema and not self._is_temp_create_target(t):
                # Guard bu adı varsayılan şemada sayıp izin verdi; veritabanı da öyle çözsün.
                t.set("db", self._default_schema_identifier(eff))
            out.append(f"{eff}.{name}")
        return out

    def _default_schema_identifier(self, eff: str) -> exp.Identifier:
        """Şemasız ada eklenecek şema adı, kullanıcının elle yazacağı biçimde.

        Oracle: tırnaksız (C##DWH dahil; tırnaklı küçük harfli ad başka bir nesnedir).
        PostgreSQL: tırnaksız ad küçük harfe iner; yapılandırmadaki ad küçük harfli sade bir ad
        değilse ("DWH_Karma") yazıldığı gibi tırnaklanır. SQL Server: gerekirse köşeli parantez."""
        raw = self._default_schema_raw or eff
        if self._dialect_key == "postgres" and not _PLAIN_LOWER_IDENT.match(raw):
            return exp.Identifier(this=raw, quoted=True)
        if self._dialect_key == "tsql" and not _PLAIN_IDENT.match(raw):
            return exp.Identifier(this=raw, quoted=True)
        return exp.Identifier(this=eff, quoted=False)

    def _reject_system_name(self, t: exp.Table, name: str, schema: str) -> None:
        """Şema sınırı varken: adı varsayılan/izinli şemada sayılıp sistem kataloğuna çözülen nesneler."""
        d = self._dialect_key
        hint = "Tablo keşfi için list_tables / describe_table araçlarını kullanın."
        if d == "postgres" and not schema and POSTGRES_CATALOG.match(name):
            raise GuardViolation(
                f"Sistem kataloğu izinli değil: {t.name}. PostgreSQL şemasız adı önce pg_catalog'da "
                f"arar. {hint} Bu ad izinli şemadaki bir tabloysa schema.tablo biçiminde yazın.")
        if d == "tsql":
            ident = t.this
            if isinstance(ident, exp.Identifier) and (ident.args.get("temporary") or ident.args.get("global_")):
                raise GuardViolation(
                    f"Geçici tablo izinli değil: {t.sql(dialect=self.dialect)}. Geçici tablolar "
                    "tempdb'dedir; şema sınırının dışındadır.")
            if name in TSQL_COMPAT_VIEWS:
                raise GuardViolation(
                    f"Sistem görünümü izinli değil: {t.name}. SQL Server uyumluluk görünümleri şema "
                    f"öneki ne olursa olsun sistem kataloğunu gösterir. {hint}")
        if d == "sqlite" and SQLITE_SYSTEM.match(name):
            raise GuardViolation(
                f"Sistem tablosu izinli değil: {t.name}. SQLite şema tabloları ve pragma_* "
                f"fonksiyonları şema sınırının dışındadır. {hint}")

    def _is_dml_alias_target(self, t: exp.Table) -> bool:
        """SQL Server: `UPDATE t SET ... FROM tablo t` / `DELETE t FROM tablo t` hedefi bir alias mı?
        Öyleyse nitelenmez (dwh.t diye bir tablo yoktur); asıl tablo FROM içinde ayrıca denetlenir."""
        if self._dialect_key != "tsql":
            return False
        stmt = t.parent
        if isinstance(stmt, exp.Update) and t.arg_key == "this":
            roots = [stmt.args.get("from_")]
        elif isinstance(stmt, exp.Delete) and t.arg_key == "tables":
            roots = [stmt.this, stmt.args.get("from_")]
        else:
            return False
        sources: list[exp.Expression] = []
        for root in roots:
            src = root.this if isinstance(root, exp.From) else root
            if src is None:
                continue
            sources.append(src)
            sources.extend(j.this for j in src.args.get("joins") or [])
        sources.extend(j.this for j in stmt.args.get("joins") or [])
        name = t.name.lower()
        return any(isinstance(s, (exp.Table, exp.Subquery)) and s.alias_or_name.lower() == name
                   for s in sources)

    @staticmethod
    def _is_temp_create_target(t: exp.Table) -> bool:
        """`CREATE TEMP TABLE ad ...` hedefi: geçici tablo şemayla nitelenemez (pg_temp'te oluşur)."""
        node = t.parent
        if isinstance(node, exp.Schema):
            node = node.parent
        if not isinstance(node, exp.Create):
            return False
        props = node.args.get("properties")
        return bool(props and props.find(exp.TemporaryProperty))

    @classmethod
    def _is_cte_reference(cls, t: exp.Table) -> bool:
        return cls._cte_definition(t) is not None

    @staticmethod
    def _cte_definition(t: exp.Table) -> exp.CTE | None:
        """Şemasız tablo adı, bu noktadan GÖRÜNEN bir CTE ise o CTE.

        Görünenler: tablonun içinde bulunduğu sorguların WITH listeleri ve (tablo bir CTE gövdesindeyse)
        aynı WITH'te o CTE'den ÖNCE tanımlananlar. Ağacın başka bir yerinde tanımlı aynı adlı CTE sayılmaz;
        sayılsaydı `WITH all_tables AS (...)` yazıp kapsam dışında gerçek all_tables okunabilirdi."""
        name = t.name.lower()
        child: exp.Expression = t
        node = t.parent
        while node is not None:
            if isinstance(node, exp.With):
                for cte in node.expressions:
                    if cte is child:
                        break
                    if cte.alias_or_name.lower() == name:
                        return cte
            else:
                w = node.args.get("with_")
                if isinstance(w, exp.With) and child is not w:
                    for cte in w.expressions:
                        if cte.alias_or_name.lower() == name:
                            return cte
            child, node = node, node.parent
        return None

    _check_tables = check_tables

    @staticmethod
    def _check_spelling_twins(tree: exp.Expression) -> None:
        """PII izi adla sürülür. DB'nin harmanlaması `[İx]` ile `[ix]`i aynı kolon sayabilir, guard saymaz; değer
        ikinci yazımla izden çıkar. Hangi harmanlamanın geçerli olduğu bilinemediği için ikisi birlikte reddedilir."""
        seen: dict[str, str] = {}
        for i in tree.find_all(exp.Identifier):
            other = seen.setdefault(fold_name(i.name), i.name)
            if other.lower() != i.name.lower():
                raise GuardViolation(
                    f"'{other}' ve '{i.name}' adları yalnızca Türkçe harf, aksan ya da boşlukla ayrılıyor; PII içeren "
                    "sorguda aynı ad tek yazımla kullanılmalı, farklı adlara farklı takma ad verilmeli.")

    def _check_engine_names(self, tree: exp.Expression) -> None:
        """Motor alt sorgu kolonunu yazıldığından başka adla verebilir; PII izi o adı görmez. SQLite ikinci `a`ya `a:1`,
        `true`/`false` adlı kolona `column2` der, adsız ifadeye de metnini ad yapar (`SELECT 1, tckn AS "1"` -> `1:1`).
        Bu yüzden satır kaynağındaki adlar birbirinden ve motorun üretebileceği adlardan farklı olmalıdır.
        `(a JOIN b) AS t` de iki yanda aynı adı taşıyan kolonu böyle adlandırır; gerçek tablonun kolonları bilinmediği için reddedilir."""
        for group in tree.find_all(exp.Subquery):
            inner = group.this
            while group.alias and isinstance(inner, (exp.Subquery, exp.Table)):
                if inner.args.get("joins"):
                    raise GuardViolation(
                        f"PII içeren sorguda parantezli JOIN'e takma ad ('{group.alias}') verilemez: aynı adlı kolonları motor yeniden "
                        "adlandırır, PII izlenemez. Parantezi kaldırın ya da kolonları alt sorguda (SELECT ...) adlarıyla seçin.")
                inner = inner.this
        for sel in tree.find_all(exp.Select):
            if self._query_role(sel) not in ("satir", "lateral"):
                continue
            holder = sel.parent
            while isinstance(holder, exp.Subquery) and not self._alias_columns(holder) and isinstance(
                    holder.parent, (exp.Subquery, exp.CTE)):
                holder = holder.parent
            listed = self._alias_columns(holder) if holder is not None else []
            names, unnamed = [], set()
            for i, proj in enumerate(sel.expressions):
                if i < len(listed):
                    names.append(listed[i])
                elif isinstance(proj, (exp.Alias, exp.Column)):
                    names.append(proj.alias_or_name.lower())
                else:
                    unnamed.add(re.sub(r"\s+", "", proj.sql(dialect=self.dialect, comments=False)).lower())
            seen: set[str] = set()
            for name in names:
                # Adsız ifade varken yalnızca sözcüklerden oluşan ad: ifadenin metni (yorumlarıyla) ancak böyle ayırt edilir
                if (name in seen or name in ("", "true", "false") or re.search(r":\d+$", name)
                        or unnamed and (not re.fullmatch(r"[\w ]+", name) or re.sub(r"\s+", "", name) in unnamed
                                        or re.fullmatch(r"column\d+", name))):
                    raise GuardViolation(
                        f"PII içeren sorguda alt sorgu ya da CTE kolonuna '{name}' adı verilemez: ad yineleniyor ya da motorun "
                        "kendi verdiği adlarla karışıyor, PII izlenemez. Her kolona AS ile ayrı ve sade bir ad verin.")
                seen.add(name)

    def _collect_pii_names(self, tree: exp.Expression) -> set[str]:
        """PII kolon adları + PII kolonuna verilen alias'lar (sabit noktaya kadar).

        Kullanım kuralı (_check_pii_usage) PII kolonunu yalnızca değer sızdırmayan
        bağlamlarda (COUNT, IS NULL, LENGTH, ...) ya da çıplak projeksiyon olarak
        kabul ettiği için, değeri taşıyan tek alias biçimi `pii_kolon AS x`'tir.
        """
        pii = {c.name.lower() for c in tree.find_all(exp.Column) if self.is_pii_name(c.name)}
        changed = True
        while changed:
            changed = False
            for a in tree.find_all(exp.Alias):
                alias = a.alias.lower()
                if (alias and alias not in pii and isinstance(a.this, exp.Column)
                        and a.this.name.lower() in pii):
                    pii.add(alias)
                    changed = True
            # WITH x(a, b) AS (...) / (...) AS t(a, b): kolon alias listeleri -> temkinli
            for ta in tree.find_all(exp.TableAlias):
                cols = ta.args.get("columns") or []
                if not cols:
                    continue
                src = ta.parent
                if src is not None and any(c.name.lower() in pii for c in src.find_all(exp.Column)):
                    for col in cols:
                        n = col.name.lower()
                        if n not in pii:
                            pii.add(n)
                            changed = True
        return pii

    # ---------- kaynak çözümü: bir kolon gerçekten hangi değeri taşıyor? ----------
    @staticmethod
    def _query_role(query: exp.Expression) -> str:
        """Alt sorgunun kullanıldığı yer: 'satir' (CTE, FROM/JOIN), 'lateral', 'exists' ya da 'deger'."""
        node = query
        while (isinstance(node.parent, (exp.Subquery, exp.SetOperation))
               and node.arg_key in ("this", "expression")):
            node = node.parent
        p = node.parent
        if isinstance(p, exp.Lateral):
            return "lateral"
        if isinstance(p, (exp.CTE, exp.From, exp.Join)) and node.arg_key == "this":
            return "satir"
        return "exists" if isinstance(p, exp.Exists) else "deger"

    def _row_sources(self, sel: exp.Select) -> list[exp.Expression]:
        """SELECT'in satır kaynakları; parantezli join'lerin içindeki kaynaklar dahil."""
        out: list[exp.Expression] = []
        todo = self._select_sources(sel)
        while todo:
            src = todo.pop()
            out.append(src)
            todo += [j.this for j in src.args.get("joins") or []]
            if isinstance(src, exp.Subquery) and not isinstance(src.this, exp.Query):
                todo.append(src.this)               # FROM (a JOIN b ON ...)
            elif isinstance(src, exp.Subquery) and isinstance(src.this, exp.Subquery):
                todo.append(src.this)               # FROM ((SELECT ...) a JOIN (SELECT ...) b ON ...)
        return out

    def _visible_scopes(self, node: exp.Expression) -> list[list[exp.Expression]]:
        """Bu noktadan görünen satır kaynakları, içten dışa. Türetilmiş tablo ve CTE gövdesi dışarıyı
        görmez; ilişkili alt sorgu ve LATERAL görür."""
        out = []
        sel = node.find_ancestor(exp.Select)
        while sel is not None:
            out.append(self._row_sources(sel))
            if self._query_role(sel) == "satir":
                break
            sel = sel.find_ancestor(exp.Select)
        return out

    def _source_outputs(self, src: exp.Expression) -> list[tuple[str | None, exp.Expression]] | None:
        """Türetilmiş kaynağın (alt sorgu, CTE, LATERAL) kolonları: (ad, ifade). Ad None: motor adlandırır,
        guard bilemez. Dönüş None: kaynak çözülemiyor (gerçek tablo, UNNEST, PIVOT, UNION ...)."""
        if src.args.get("pivots"):
            return None
        cte = self._cte_definition(src) if isinstance(src, exp.Table) and not src.db else None
        holder = cte if cte is not None else src
        if not isinstance(holder, (exp.CTE, exp.Subquery, exp.Lateral)):
            return None
        query, cols = holder.this, self._alias_columns(holder)
        while isinstance(query, exp.Subquery):
            if query.args.get("joins") or query.args.get("pivots"):
                return None
            query, cols = query.this, cols or self._alias_columns(query)
        if not isinstance(query, exp.Select):
            return None
        out: list[tuple[str | None, exp.Expression]] = []
        for i, proj in enumerate(query.expressions):
            body = proj.this if isinstance(proj, exp.Alias) else proj
            if i < len(cols):
                name = cols[i]
            elif isinstance(proj, (exp.Alias, exp.Column)):
                name = proj.alias_or_name.lower()
            else:
                name = None
            out.append((name, body))
        return out

    @staticmethod
    def _alias_columns(node: exp.Expression) -> list[str]:
        ta = node.args.get("alias")
        return [c.name.lower() for c in ta.args.get("columns") or []] if isinstance(ta, exp.TableAlias) else []

    def _source_pii_state(self, src: exp.Expression, name: str) -> str:
        """Kaynağın `name` kolonu: 'pii' (gerçek PII kolonu), 'yok' (böyle bir kolonu yok) ya da
        'belirsiz' (ajanın ürettiği bir değer ya da PII olmayan bir kolon olabilir)."""
        outputs = self._source_outputs(src)
        if outputs is None:
            real = isinstance(src, exp.Table) and not src.args.get("pivots") and (
                bool(src.db) or not self._is_cte_reference(src))
            return "pii" if real and self.is_pii_name(name) else "belirsiz"
        bodies = [body for n, body in outputs if n == name]
        if any(not (isinstance(b, exp.Column) and self._is_real_pii_column(b)) for b in bodies):
            return "belirsiz"
        if bodies:
            return "pii"
        return "belirsiz" if any(n is None for n, _ in outputs) else "yok"

    def _is_real_pii_column(self, col: exp.Column) -> bool:
        """Kolon, takma adlar çözülünce gerçek bir tablonun PII kolonuna mı iniyor? Şüphede False."""
        name = col.name.lower()
        quals = [p.name.lower() for p in col.parts[:-1]]
        scopes = self._visible_scopes(col)
        if quals:
            quals = quals[-2:]                      # katalog.şema.tablo.kolon -> şema.tablo
            for sources in scopes:
                states = [self._source_pii_state(s, name) for s in sources if self._source_matches(s, quals)]
                if states:
                    return all(st == "pii" for st in states)
            return False
        # Niteleyicisiz ad hangi kaynağa çözülecek bilinemez: hiçbir görünür kaynak şüpheli olmamalı
        states = [self._source_pii_state(s, name) for sources in scopes for s in sources]
        return "pii" in states and "belirsiz" not in states

    def _check_whole_row_references(self, tree: exp.Expression) -> None:
        """Satırın tamamını tek değer olarak veren yazımlar kolon adı içermez, PII denetimine takılmaz (#52)."""
        for star in tree.find_all(exp.Star):
            holder = star.parent if isinstance(star.parent, exp.Column) else star
            p = holder.parent.parent if isinstance(holder.parent, exp.Distinct) else holder.parent
            if not isinstance(p, PII_SAFE_AGGS):
                raise GuardViolation(
                    "'*' yalnızca COUNT(*) içinde kullanılabilir; fonksiyona ya da dönüşüme verilen '*' satırın "
                    "bütün kolonlarını (PII dahil) taşır. Kolonları açıkça yazın.")
        for inx in tree.find_all(exp.In):
            if inx.args.get("field") is not None:      # SQLite: x IN tablo
                raise GuardViolation("IN <tablo> biçimi izinli değil; IN (SELECT kolon FROM ...) yazın.")
        for dot in tree.find_all(exp.Dot):
            if isinstance(dot.expression, exp.Identifier) and self.is_pii_name(dot.expression.name):
                raise GuardViolation(
                    f"Tüm satır ya da bileşik değer üzerinden PII alanı okunamaz: {dot.sql(dialect=self.dialect)}")
        if self._dialect_key in NO_WHOLE_ROW_REFERENCE:
            return
        for col in tree.find_all(exp.Column):
            if isinstance(col.this, exp.Star):
                continue
            if col.table:
                if (self._dialect_key in ("postgres", "redshift") and col.name.lower() in ROW_FUNCTION_ATTRIBUTES
                        and not self._derived_source_has(col)):
                    raise GuardViolation(
                        f"Tüm satır başvurusu izinli değil: {col.sql(dialect=self.dialect)}. PostgreSQL bunu "
                        f"{col.name}({col.table}) çağrısı olarak yorumlayabilir.")
                continue
            if self._names_whole_row(col):
                raise GuardViolation(
                    f"Tüm satır başvurusu izinli değil: '{col.name}' hem tablo adı/alias'ı hem kolon gibi "
                    "kullanılıyor. Kolonu kaynağıyla niteleyin (alias.kolon) ya da başka bir alias verin.")

    def _derived_source_has(self, col: exp.Column) -> bool:
        """Nitelikli kolon, türetilmiş kaynağın gerçekten ürettiği bir kolon mu? Adsız `MAX(x)` projeksiyonuna
        PostgreSQL 'max' adını verir."""
        name = col.name.lower()
        quals = [p.name.lower() for p in col.parts[:-1]][-2:]
        for sources in self._visible_scopes(col):
            matched = [s for s in sources if self._source_matches(s, quals)]
            if matched:
                return all(any((n or (_part_name(b).lower() if isinstance(b, exp.Func) else None)) == name
                               for n, b in self._source_outputs(s) or []) for s in matched)
        return False

    def _names_whole_row(self, col: exp.Column) -> bool:
        p = col.parent
        if isinstance(p, (*PII_SAFE_AGGS, exp.Group)) or (
                isinstance(p, exp.Is) and isinstance(p.expression, exp.Null)):
            return False                            # COUNT(m), m IS NULL: değer taşımaz
        name = col.name.lower()
        for sources in self._visible_scopes(col):
            if any(n == name for s in sources for n, _ in self._source_outputs(s) or []):
                return False                        # aynı adlı gerçek bir kolon var; motor onu seçer
            for s in sources:
                derived = isinstance(s.this, exp.Query) if isinstance(s, exp.Lateral) else True
                if (isinstance(s, (exp.Table, exp.Subquery, exp.Lateral)) and derived
                        and s.alias_or_name.lower() == name):
                    return True
        return False

    @staticmethod
    def _check_column_alias_lists(tree: exp.Expression) -> None:
        """`t AS m(a, b)` kolonları konumla yeniden adlandırır; t'nin kolonları SQL'de yazmadığı için hangi
        adın PII olduğu görülemez (#53). Yalnızca kolonları görünen SELECT'te, CTE'de ve UNNEST'te izinli."""
        for ta in tree.find_all(exp.TableAlias):
            if not ta.args.get("columns"):
                continue
            src = ta.parent
            query = src.this if isinstance(src, (exp.CTE, exp.Subquery, exp.Lateral)) else None
            while isinstance(query, exp.Subquery) and not query.args.get("joins"):
                query = query.this
            if isinstance(src, exp.Unnest) or isinstance(query, (exp.Select, exp.SetOperation)):
                continue
            if isinstance(src, exp.Lateral) and not isinstance(query, exp.Subquery):
                continue                            # LATERAL <fonksiyon>: tablo kolonu taşımaz
            raise GuardViolation(
                "Tablo, CTE başvurusu ya da parantezli join üzerinde kolon takma ad listesi izinli değil "
                "(hangi kolonun PII olduğu izlenemez). Kolonları alt sorguda adlarıyla seçin.")

    def _check_membership_oracles(self, tree: exp.Expression, pii: set[str]) -> None:
        """"Bu TCKN tabloda var mı?" türü üyelik sorgularını engeller: ajanın yazdığı bir
        değerin PII adı altında sorguya sokulup gerçek PII kolonuyla karşılaştırılması."""
        if tree.find(exp.Values):
            raise GuardViolation("VALUES ifadesi izinli değil.")
        if pii and tree.find(exp.Union, exp.Intersect, exp.Except):
            raise GuardViolation(
                "PII kolonu içeren sorgularda UNION/INTERSECT/EXCEPT izinli değil "
                "(dışarıdan değer ekleyerek üyelik testi yapılabilir).")
        for a in tree.find_all(exp.Alias):
            if a.parent is tree:          # en dış projeksiyon alias'ları join'e giremez
                continue
            if self.is_pii_name(a.alias) and not (
                    isinstance(a.this, exp.Column) and a.this.name.lower() in pii):
                raise GuardViolation(
                    f"Alt sorguda PII adına benzeyen alias '{a.alias}' yalnızca bir PII kolonunu "
                    "yeniden adlandırabilir; hesaplanan ifadelere başka bir ad verin.")
        for ta in tree.find_all(exp.TableAlias):
            for col in ta.args.get("columns") or []:
                if self.is_pii_name(col.name):
                    raise GuardViolation(
                        f"Kolon alias listesinde PII adı '{col.name}' kullanılamaz.")
        for j in tree.find_all(exp.Join):
            if (j.args.get("method") or "").upper() == "NATURAL":
                raise GuardViolation(
                    "NATURAL JOIN izinli değil (hangi kolonların eşleştiği görülemez); ON ile yazın.")
            for ident in j.args.get("using") or []:
                name = ident.name.lower()
                if name not in pii and not self.is_pii_name(name):
                    continue
                states = [self._source_pii_state(s, name) for s in (self._visible_scopes(j) or [[]])[0]]
                if (self._source_pii_state(j.this, name) != "pii" or states.count("pii") < 2
                        or "belirsiz" in states):
                    raise GuardViolation(self._forged_compare_message(ident.name))

    @staticmethod
    def _forged_compare_message(name: str) -> str:
        return (f"'{name}' karşılaştırması izinli değil: iki tarafın da gerçek bir PII kolonu olduğu doğrulanamadı "
                "(ajanın ürettiği bir değerle üyelik testi yapılabilir). Kolonları alias ile niteleyin; PII "
                "kolonuna, başka bir kolonda ya da ifadede kullanılmayan bir takma ad verin.")

    def _check_pii_usage(self, tree: exp.Expression, pii: set[str]) -> None:
        for col in tree.find_all(exp.Column):
            if col.name.lower() not in pii:
                continue
            if not self._pii_context_ok(col, tree, pii):
                if self._is_inner_projection(col, tree):
                    raise GuardViolation(
                        f"PII kolonu '{col.name}' döndüren alt sorgu değer olarak kullanılamaz (skaler alt sorgu, IN, "
                        "ANY, ARRAY ...); yalnızca FROM/JOIN, CTE ya da EXISTS içinde olabilir. Ortak kayıt kontrolünü "
                        "JOIN ya da EXISTS ile yazın.", pii_column=col.name)
                if self._is_pii_pair(col.parent, pii):
                    raise GuardViolation(self._forged_compare_message(col.name), pii_column=col.name)
                ctx = type(col.parent).__name__ if col.parent else "?"
                raise GuardViolation(
                    f"PII kolonu '{col.name}' bu bağlamda kullanılamaz ({ctx}). PII kolonları yalnızca "
                    "COUNT/COUNT(DISTINCT), IS [NOT] NULL, kolon=kolon join, GROUP BY, PARTITION BY, "
                    "LENGTH() ve iç sorgu projeksiyonunda kullanılabilir.", pii_column=col.name)

    @staticmethod
    def _check_order_by_position(tree: exp.Expression, pii: set[str]) -> None:
        """`ORDER BY 2` kolon adı içermediği için _check_pii_usage'a görünmez; LIMIT ile en yaşlı ya da en yüksek
        maaşlı kaydı verir (#56). PII döndüren sorguda sıralama terimi ya kolon içermeli (ada göre denetlenir) ya da
        PII olmayan bir konumu göstermelidir; `ALL` gibi tanınmayan her sabit reddedilir."""
        for holder in tree.find_all(exp.Select, exp.Subquery):
            terms = [t for key in ("order", "sort", "cluster") if holder.args.get(key)
                     for t in holder.args[key].expressions]
            if not terms:
                continue
            query = holder.unnest() if isinstance(holder, exp.Subquery) else holder      # (SELECT ...) ORDER BY 2
            hidden = {}
            for n, proj in enumerate(query.selects, 1):
                col = proj.unalias()
                if isinstance(col, exp.Column) and col.name.lower() in pii:
                    hidden[n] = col.name
            for term in terms if hidden else ():
                e = term.this if isinstance(term, exp.Ordered) else term
                while isinstance(e, (exp.Paren, exp.Pos, exp.Neg, exp.Collate)):          # SQLite bunları da konum sayar
                    e = e.this
                if isinstance(e, exp.Literal) and e.is_int:
                    if int(e.name) not in hidden:
                        continue
                    what = f"{e.name}. sıradaki PII kolonuna ('{hidden[int(e.name)]}') göre"
                elif isinstance(e, (exp.Null, exp.Subquery)) or e.find(exp.Column):
                    continue
                else:
                    what = f"'{e.sql()}' ile"
                raise GuardViolation(
                    f"PII kolonu döndüren sorguda ORDER BY {what} sıralama yapılamaz: LIMIT ile birlikte kişinin sırasını "
                    "verir. PII olmayan bir kolonu adıyla yazarak sıralayın.")

    # ---------- örtük sıralama ----------
    def _check_row_order(self, tree: exp.Expression, pii: set[str]) -> None:
        """Motor GROUP BY / PARTITION BY / indeks yüzünden satırları PII sırasında verebilir. O sıraya bağlı bir seçim
        (LIMIT, ROW_NUMBER, LAG, ANY_VALUE ...) `ORDER BY <PII>` yazılmadan "en yaşlı müşteri"yi döndürür.

        Kural: PII'ye dokunan sorguda sıraya bağlı işlemin sonucu geliş sırasından bağımsız olmalı. Bu, döndürülen her
        kolon sıralama ya da bölüm anahtarındaysa sağlanır: beraberlikte kalan satırlar o zaman birbirinin aynısıdır.
        Döndürülen PII de buna dahildir: ilk satırlardaki farklı PII sayısı iki kişinin sırasını verir."""
        if not pii:
            return
        for q in tree.find_all(exp.Select, exp.Subquery, exp.SetOperation):
            on = q.args["distinct"].args.get("on") if isinstance(q.args.get("distinct"), exp.Distinct) else None
            if not (q.args.get("limit") or q.args.get("offset") or on):
                continue
            sel = q.unnest() if isinstance(q, exp.Subquery) else q
            if isinstance(sel, exp.Select) and self._is_single_row(sel):
                continue
            order = q.args.get("order")
            keys = self._resolve_terms(order.expressions if order else [], sel)
            if all(self._is_constant(k) for k in keys):         # sıralama yok sayılır: motor ilk satırlarda durabilir
                self._require_never_fails(q, pii, "LIMIT/TOP/FETCH/OFFSET")
            self._require_order_free(q, sel, keys, pii, "DISTINCT ON" if on else "LIMIT/TOP/FETCH/OFFSET")
        for w in tree.find_all(exp.Window):
            sel = w.find_ancestor(exp.Select)
            if sel is None or w.arg_key == "windows":
                continue
            func = w.this.this if isinstance(w.this, exp.Filter) else w.this
            named, spec = w.args.get("alias") and w.args.get("over") != "KEEP", w.args.get("spec")
            if isinstance(func, TIE_SAFE_WINDOW) and not named and (
                    spec is None or (spec.args.get("kind") or "").upper() == "RANGE"):
                continue
            part = w.args.get("partition_by") or []
            if self._pii_fixed_within(sel, part, pii):
                continue
            order = w.args.get("order")
            keys = [*part, *(o.this if isinstance(o, exp.Ordered) else o for o in (order.expressions if order else []))]
            name = "adlandırılmış pencere (WINDOW)" if named else f"{self._func_name(func)} OVER (...)"
            self._require_order_free(sel, sel, keys, pii, name)
        for agg in tree.find_all(ORDER_DEPENDENT_AGGS):
            sel = agg.find_ancestor(exp.Select)
            if sel is None or agg.find_ancestor(exp.Window, exp.Select) is not sel:
                continue
            group = self._group_terms(sel)
            if self._touches_pii(sel, pii) and not self._pii_fixed_within(sel, group, pii):
                raise GuardViolation(
                    f"PII kolonuna dokunan sorguda {self._func_name(agg)} kullanılamaz: hangi satırı seçeceği satırların geliş "
                    "sırasına bağlıdır ve PII sırasını sızdırabilir. MIN ya da MAX kullanın.")
        if self.oracle:
            for col in tree.find_all(exp.Column):
                if col.name.lower() == "rownum" and self._touches_pii(col.find_ancestor(exp.Select), pii):
                    raise GuardViolation(
                        "PII kolonuna dokunan sorguda ROWNUM kullanılamaz: satırların geliş sırası PII sırasını "
                        "sızdırabilir. ORDER BY ile birlikte FETCH FIRST n ROWS ONLY yazın.")
        if self._dialect_key in ("sqlite", "mysql"):
            for sel in tree.find_all(exp.Select):
                self._check_ungrouped_columns(sel, pii)
        self._check_order_exact(tree, pii)

    # ---------- sıradan bağımsız sanılan işlemler ----------
    def _check_order_exact(self, tree: exp.Expression, pii: set[str]) -> None:
        """SUM, MIN, EXISTS ... satır sırasından bağımsız sayılır, ama ajan girdiyi seçerse değildir:

        - toplam: taşma ve yuvarlama, sayıların hangi sırayla toplandığına bağlıdır (1e308 + 1e308 - 1e308),
        - MIN/MAX, DISTINCT, GROUP BY: eşit sayılan farklı yazımlardan (0 ve 0.0, 'a' ve 'A') ilk geleni döndürür,
        - EXISTS, IN: ilk eşleşmede durur; sonraki satırdaki hata ancak o satır önce gelirse görünür,
        - SQLite'ta çok satırlı skaler alt sorgu: ilk satırın değeridir.

        Hepsi yalnızca satırlar PII sırasında gelebiliyorsa (sorgu PII'ye dokunuyorsa) denetlenir."""
        for agg in tree.find_all(*SUMMING_AGGS, *EXTREME_AGGS):
            sel = agg.find_ancestor(exp.Select)
            if sel is None or not self._touches_pii(sel, pii):
                continue
            node = agg.parent if isinstance(agg.parent, exp.Filter) else agg
            window = node.parent if isinstance(node.parent, exp.Window) and node.arg_key == "this" else None
            part = (window.args.get("partition_by") or []) if window is not None else self._group_terms(sel)
            if self._pii_fixed_within(sel, part, pii):
                continue
            if isinstance(agg, SUMMING_AGGS):
                if self._magnitude(agg.this) > MAX_MAGNITUDE:
                    raise GuardViolation(
                        f"PII kolonuna dokunan sorguda '{agg.sql(dialect=self.dialect)}' izinli değil: çok büyük, kesirli "
                        "ya da büyüklüğü bilinmeyen değerlerin toplamı satırların geliş sırasına bağlıdır ve PII sırasını "
                        "sızdırabilir. Kolonları doğrudan toplayın; CASE içinde küçük tam sayılar kullanın.")
            elif agg.expressions or not self._is_uniform(agg.this):
                self._reject_mixed(agg, self._func_name(agg))
        for sel in tree.find_all(exp.Select):
            distinct = sel.args.get("distinct")
            if not (distinct or sel.args.get("group")) or not self._touches_pii(sel, pii):
                continue
            keys = self._group_terms(sel)
            if not self._pii_fixed_within(sel, keys, pii):
                for key in [*keys, *self._raw_group_terms(sel)]:
                    if not self._is_uniform(key):
                        self._reject_mixed(key, "GROUP BY")
            for proj in sel.expressions if distinct else ():
                if not self._is_uniform(proj):
                    self._reject_mixed(proj, "DISTINCT")
        for sub, user in self._value_subqueries(tree):
            if isinstance(user, (exp.Exists, exp.In, exp.Any, exp.All)):
                self._require_never_fails(sub, pii, user.key.upper())
        if self._dialect_key == "sqlite":
            self._check_scalar_subqueries(tree, pii)

    def _value_subqueries(self, tree: exp.Expression):
        """Satır kaynağı olmayan alt sorgular ve onları kullanan düğüm (EXISTS, IN, karşılaştırma ...)."""
        for sub in tree.find_all(exp.Select):
            holder: exp.Expression = sub
            while isinstance(holder.parent, exp.Subquery):
                holder = holder.parent
            if holder.parent is not None and self._query_role(sub) in ("exists", "deger"):
                yield sub, holder.parent

    def _check_scalar_subqueries(self, tree: exp.Expression, pii: set[str]) -> None:
        """SQLite çok satırlı skaler alt sorgunun ilk satırını alır; diğer motorlar hata verir."""
        for sub, user in self._value_subqueries(tree):
            if (not isinstance(user, (exp.Exists, exp.In, exp.Any, exp.All)) and not self._is_single_row(sub)
                    and not sub.args.get("limit") and self._touches_pii(sub, pii)):
                raise GuardViolation(
                    "PII kolonuna dokunan skaler alt sorgu birden çok satır döndürebilir; SQLite ilk satırı alır ve bu seçim "
                    "satırların geliş sırasına bağlıdır. MIN, MAX ya da COUNT kullanın.")

    def _reject_mixed(self, node: exp.Expression, what: str) -> None:
        raise GuardViolation(
            f"PII kolonuna dokunan sorguda {what} için '{node.sql(dialect=self.dialect)}' izinli değil: eşit sayılıp farklı "
            "yazılan değerlerden (0 ve 0.0, 'a' ve 'A') hangisinin döneceği satırların geliş sırasına bağlıdır ve PII sırasını "
            "sızdırabilir. Kolonu doğrudan kullanın ya da CASE dallarına aynı türden, birbirinden açıkça farklı sabitler yazın.")

    def _require_never_fails(self, query: exp.Expression, pii: set[str], what: str) -> None:
        """Motorun erken durabildiği sorguda satır başına hata olamaz: hatanın görünmesi, o satırın önce geldiğini söyler."""
        if not self._touches_pii(query, pii):
            return
        for n in self._reachable(query):
            if isinstance(n, NEVER_FAILS) and not isinstance(n, exp.Like):
                continue
            if isinstance(n, SUMMING_AGGS):
                ok = self._magnitude(n.this) <= MAX_MAGNITUDE
            elif isinstance(n, (exp.Like, exp.ILike)):          # kaçış karakteriyle biten desen PostgreSQL'de hatadır
                ok = isinstance(n.expression, exp.Literal) and "\\" not in n.expression.name
            elif isinstance(n, (exp.Add, exp.Sub, exp.Mul, exp.Div, exp.IntDiv, exp.Mod)):
                ok = (self._magnitude(n) <= MAX_MAGNITUDE and (
                    not isinstance(n, (exp.Div, exp.IntDiv, exp.Mod)) or self._literal_size(n.expression) is not None)
                    or isinstance(n, (exp.Add, exp.Sub)) and isinstance(n.expression, exp.Interval))
            elif isinstance(n, exp.Cast):
                ok = n.to.this in exp.DataType.TEXT_TYPES or self._is_iso_date(n.this)
            elif isinstance(n, (exp.DateStrToDate, exp.StrToDate, exp.StrToTime, exp.TsOrDsToDate)):        # Oracle: DATE '2024-01-01'
                ok = self._is_iso_date(n.this) and n.text("format") in ("", "%Y-%m-%d")
            elif isinstance(n, exp.Substring):                  # negatif uzunluk PostgreSQL'de hatadır
                ok = all(isinstance(c, exp.Literal) for k, c in n.args.items() if k != "this" and c is not None)
            else:
                ok = not isinstance(n, (exp.Func, exp.Binary, exp.Escape, exp.Bracket)) or isinstance(n, exp.Dot)
            if not ok:
                raise GuardViolation(
                    f"PII kolonuna dokunan {what} sorgusunda '{n.sql(dialect=self.dialect)}' izinli değil: motor ilk uygun satırda "
                    "durabilir; ifadenin hata verip vermemesi satırların geliş sırasına bağlı olur ve PII sırasını sızdırabilir. "
                    "Koşulu düz karşılaştırmalarla yazın ya da COUNT ile JOIN kullanın.")

    @staticmethod
    def _is_iso_date(node: exp.Expression) -> bool:
        if not isinstance(node, exp.Literal) or not node.is_string:
            return False
        try:
            datetime.fromisoformat(node.name)
        except ValueError:
            return False
        return True

    def _column_bodies(self, col: exp.Column) -> list[exp.Expression] | None:
        """Kolonun türetilmiş kaynaklardaki tanımları; gerçek tablodan geliyorsa boş. None: çözülemiyor."""
        name, quals = col.name.lower(), [p.name.lower() for p in col.parts[:-1]][-2:]
        out: list[exp.Expression] = []
        real = False                                                # adı verebilecek gerçek bir tablo görüldü mü?
        for sources in self._visible_scopes(col):
            sources = [s for s in sources if not quals or self._source_matches(s, quals)]
            for src in sources:
                outputs = self._source_outputs(src)
                if outputs is None:
                    if not isinstance(src, exp.Table) or src.args.get("pivots") or (
                            not src.db and self._cte_definition(src) is not None):
                        if isinstance(src, exp.Subquery) and not isinstance(src.this, exp.Query):
                            continue                                # FROM (a JOIN b): kaynakları ayrıca listede
                        return None
                    real = True
                    continue
                bodies = [body for n, body in outputs if n == name]
                if not bodies and any(n is None for n, _ in outputs):
                    return None                                     # adı motor veriyor; bu kolon o olabilir
                out += bodies
            if quals and sources:
                break
        return out if out or real else None                         # kaynağı bulunamayan kolon güvenilir sayılmaz

    @staticmethod
    def _literal_size(node: exp.Expression) -> float | None:
        """Sıfırdan farklı sayı sabitinin büyüklüğü (1/x için de geçerli olsun diye en az 1); değilse None."""
        while isinstance(node, (exp.Paren, exp.Neg)):
            node = node.this
        if not isinstance(node, exp.Literal) or node.is_string:
            return None
        try:
            v = abs(float(node.name))
        except ValueError:
            return None
        return max(v, 1 / v) if v and math.isfinite(v) and math.isfinite(1 / v) else None

    def _is_constant(self, node: exp.Expression) -> bool:
        """İfade hiçbir gerçek kolona dayanmıyor mu? Çözülemeyen kolon için evet: denetim o zaman çalışır."""
        todo, seen = [node], set()
        while todo:
            for n in todo.pop().walk():
                if isinstance(n, exp.AggFunc):
                    return False
                if isinstance(n, exp.Column):
                    bodies = self._column_bodies(n)
                    if bodies == []:
                        return False
                    todo += [b for b in bodies or [] if id(b) not in seen]
                    seen |= {id(b) for b in bodies or []}
        return True

    def _magnitude(self, node: exp.Expression | None, memo: dict[int, float] | None = None) -> float:
        """İfadenin alabileceği büyüklüğün kaba üst sınırı. Kesirli CASE sonucu ve tanınmayan ifade için sonsuz."""
        memo = {} if memo is None else memo
        if node is None:
            return math.inf
        if id(node) not in memo:
            memo[id(node)] = math.inf                              # döngüye karşı
            memo[id(node)] = self._measure(node, lambda n: self._magnitude(n, memo))
        return memo[id(node)]

    def _measure(self, node: exp.Expression, size) -> float:
        if isinstance(node, exp.Literal):
            if node.is_string:
                return math.inf
            v = float(node.name)
            return max(abs(v), 1.0) if v.is_integer() else math.inf
        if isinstance(node, exp.Column):
            bodies = self._column_bodies(node)
            return math.inf if bodies is None else max([size(b) for b in bodies] or [COLUMN_MAGNITUDE])
        if isinstance(node, SMALL_FUNCS):
            return COLUMN_MAGNITUDE
        if isinstance(node, exp.Distinct):
            return max(size(e) for e in node.expressions)
        if isinstance(node, (exp.Greatest, exp.Least, *EXTREME_AGGS)) and node.expressions:
            return max(size(e) for e in (node.this, *node.expressions))
        if isinstance(node, (*SHAPE_KEEPING, *SUMMING_AGGS, *EXTREME_AGGS, exp.Filter, exp.Window, exp.Nullif)):
            return size(node.this) if not node.args.get("default") else math.inf
        if isinstance(node, (exp.Add, exp.Sub)):
            constants = [self._literal_size(x) for x in (node.this, node.expression)]
            if None not in constants:                              # (1 - 0.18): satırdan satıra değişmez
                return sum(constants)
            return size(node.this) + size(node.expression)
        if isinstance(node, (exp.Mul, exp.Div, exp.IntDiv, exp.Mod)):
            left, right = node.this, node.expression
            sizes = [self._literal_size(x) or size(x) for x in (left, right)]
            if isinstance(node, exp.Mul):
                return sizes[0] * sizes[1]
            if self._literal_size(right) is not None:
                return sizes[0] * (1 if isinstance(node, exp.Mod) else sizes[1])
            denom = right.unnest()
            return sizes[0] if self._is_pure(denom.this if isinstance(denom, exp.Nullif) else denom) else math.inf  # ajanın kurduğu payda sıfıra çok yakın olabilir
        if isinstance(node, exp.Case):
            return max(size(b) for b in self._branches(node))
        if isinstance(node, (exp.If, exp.Coalesce)):
            return max(size(b) for b in self._branches(node))
        if isinstance(node, (exp.Subquery, exp.Select)):
            query = node.unnest() if isinstance(node, exp.Subquery) else node
            return size(query.selects[0]) if isinstance(query, exp.Select) and len(query.selects) == 1 else math.inf
        return math.inf

    @staticmethod
    def _branches(node: exp.Expression) -> list[exp.Expression]:
        """CASE / IF / COALESCE'in verebileceği değerler; yazılmamış ELSE NULL sayılır."""
        if isinstance(node, exp.Coalesce):
            return [node.this, *node.expressions]
        ifs = node.args.get("ifs") if isinstance(node, exp.Case) else [node]
        last = node.args.get("default" if isinstance(node, exp.Case) else "false")
        return [*(i.args["true"] for i in ifs), last if last is not None else exp.Null()]

    def _is_pure(self, node: exp.Expression, depth: int = 0) -> bool:
        """Değeri ajan biçimlendirmemiş: gerçek kolon, sayım ya da bunların doğrudan toplaması."""
        if depth > 50:
            return False
        if isinstance(node, exp.Column):
            bodies = self._column_bodies(node)
            return bodies is not None and all(self._is_pure(b, depth + 1) for b in bodies)
        if isinstance(node, (exp.Count, exp.ApproxDistinct, exp.CountIf, exp.Length)):
            return True
        if isinstance(node, (exp.Paren, exp.Alias, *SUMMING_AGGS, *EXTREME_AGGS)) and not (
                isinstance(node, EXTREME_AGGS) and node.expressions):
            return self._is_pure(node.this, depth + 1)
        return False

    def _is_unshifted(self, node: exp.Expression) -> bool:
        """Kolonların yalnızca çarpımı ya da oranı mı? Çıkarma yoksa ajan işaretin değiştiği yeri seçemez."""
        if isinstance(node, (exp.Paren, exp.Cast)):
            return self._is_unshifted(node.this)
        if isinstance(node, (exp.Mul, exp.Div)):
            return self._is_unshifted(node.this) and self._is_unshifted(node.expression)
        return isinstance(node, exp.Literal) or self._is_pure(node.this if isinstance(node, exp.Nullif) else node)

    def _is_counted(self, node: exp.Expression, depth: int = 0) -> bool:
        """Değer kesin olarak tamsayı mı: COUNT, LENGTH ya da bunların toplamı, en küçüğü, en büyüğü."""
        if isinstance(node, (exp.Count, exp.ApproxDistinct, exp.CountIf, exp.Length)):
            return True
        if isinstance(node, exp.Column):
            bodies = self._column_bodies(node)
            return depth < 50 and bool(bodies) and all(self._is_counted(b, depth + 1) for b in bodies)
        return (isinstance(node, (exp.Paren, exp.Alias, exp.Sum, *EXTREME_AGGS)) and not node.expressions
                and self._is_counted(node.this, depth))

    def _is_non_negative(self, node: exp.Expression, memo: dict[int, bool] | None = None) -> bool:
        """Değer hiçbir satırda eksi olamaz mı? Gerçek kolon için bilinemez."""
        memo = {} if memo is None else memo
        if id(node) not in memo:
            memo[id(node)] = False                                 # döngüye karşı
            memo[id(node)] = self._non_negative(node, lambda n: self._is_non_negative(n, memo))
        return memo[id(node)]

    def _non_negative(self, node: exp.Expression, check) -> bool:
        if isinstance(node, (exp.Count, exp.ApproxDistinct, exp.CountIf, exp.Length, exp.Null)):
            return True
        if isinstance(node, exp.Literal):
            return not node.is_string
        if isinstance(node, exp.Column):
            bodies = self._column_bodies(node)
            return bool(bodies) and all(check(b) for b in bodies)
        if isinstance(node, (exp.Paren, exp.Alias, exp.Cast, exp.Nullif, exp.Round, exp.Window, *EXTREME_AGGS, exp.Sum, exp.Avg)):
            return check(node.this)
        if isinstance(node, (exp.Add, exp.Mul, exp.Div)):
            return check(node.this) and check(node.expression)
        if isinstance(node, (exp.Case, exp.If, exp.Coalesce)):
            return all(check(b) for b in self._branches(node))
        return False

    def _is_uniform(self, node: exp.Expression | None, memo: dict[int, bool] | None = None) -> bool:
        """Eşit sayılan iki değer aynı mı yazılır? Değilse MIN/MAX/DISTINCT/GROUP BY ilk gelen satırı seçer."""
        memo = {} if memo is None else memo
        if node is None:
            return False
        if id(node) not in memo:
            memo[id(node)] = False                                 # döngüye karşı
            memo[id(node)] = self._uniform(node, lambda n: self._is_uniform(n, memo))
        return memo[id(node)]

    def _uniform(self, node: exp.Expression, same) -> bool:
        if isinstance(node, (exp.Literal, *SMALL_FUNCS)):
            return True
        if isinstance(node, exp.Column):
            bodies = self._column_bodies(node)
            if bodies is None or (len(bodies) > 1 and not all(self._is_pure(b) for b in bodies)):
                return False                                       # FULL JOIN USING (k): değer iki taraftan da gelebilir
            return all(same(b) for b in bodies)
        if isinstance(node, exp.Distinct):
            return all(same(e) for e in node.expressions)
        if isinstance(node, (exp.Round, exp.Ceil, exp.Floor, exp.Trunc)) and not (
                self._is_non_negative(node.this) or self._is_unshifted(node.this)):
            return False                                           # CEIL(-0.5) = -0.0: ajan kimin eksi olacağını seçebilir
        if isinstance(node, EXTREME_AGGS) and node.expressions:         # SQLite: iki argümanlı MIN/MAX satır içi seçimdir
            return False
        if isinstance(node, (*SHAPE_KEEPING, *SUMMING_AGGS, *EXTREME_AGGS, exp.Filter, exp.Window, exp.Nullif)):
            return same(node.this) and not node.args.get("default")
        if isinstance(node, (exp.Add, exp.Sub)):
            return same(node.this) and same(node.expression)
        if isinstance(node, (exp.Mul, exp.Div, exp.IntDiv, exp.Mod)):   # 0 * -1.0 = -0.0: iki çarpan da ajanınsa sıfırın işareti seçilir
            left, right = node.this, node.expression
            if self._magnitude(node) > MAX_MAGNITUDE:
                return False
            if self._literal_size(right) is not None:
                return same(left)
            if isinstance(node, exp.Mul) and self._literal_size(left) is not None:
                return same(right)
            if not (same(left) and same(right)):
                return False
            fixed_sign = self._is_non_negative(right) and (not isinstance(node, exp.Mul) or self._is_non_negative(left))
            return fixed_sign or (self._is_pure(left) and self._is_pure(right))
        if isinstance(node, (exp.Case, exp.If, exp.Coalesce)):
            return self._uniform_branches(node, same)
        if isinstance(node, TEXT_AND_DATE_FUNCS):
            rest = [c for k, c in node.args.items() if k != "this" and isinstance(c, exp.Expression)]
            return same(node.this) and all(isinstance(c, (exp.Literal, exp.Var)) for c in rest)
        if isinstance(node, exp.Anonymous) and node.name.lower() == "trunc" and node.expressions:       # Oracle: TRUNC(tarih)
            return same(node.expressions[0]) and all(isinstance(c, exp.Literal) for c in node.expressions[1:])
        if isinstance(node, (exp.Subquery, exp.Select)):
            query = node.unnest() if isinstance(node, exp.Subquery) else node
            return isinstance(query, exp.Select) and len(query.selects) == 1 and same(query.selects[0])
        return False

    def _uniform_branches(self, node: exp.Expression, same) -> bool:
        todo, literals, others = [node], [], []
        while todo:
            b = todo.pop().unnest()
            if isinstance(b, (exp.Case, exp.If, exp.Coalesce)):
                todo += self._branches(b)
            elif isinstance(b, exp.Neg) and isinstance(b.this, exp.Literal):
                literals.append(("-" + b.this.name, b.this.is_string))
            elif isinstance(b, exp.Literal):
                literals.append((b.name, b.is_string))
            elif not isinstance(b, exp.Null):
                others.append(b)
        if others:
            if len({b.sql(dialect=self.dialect) for b in others}) > 1 or not same(others[0]):
                return False
            if not literals:
                return True
            # Sabit, kolondaki eşit değerle aynı yazılmalı: sayımda tamsayı, metinde büyük/küçük harfi ayıran harmanlama
            if all(is_string for _, is_string in literals):
                return self._dialect_key not in ("tsql", "mysql") and self._is_pure(others[0])
            return self._is_counted(others[0]) and all(not is_string and t.isdigit() for t, is_string in literals)
        if len({is_string for _, is_string in literals}) > 1:
            return False
        texts = {t for t, _ in literals}
        if any(is_string for _, is_string in literals):
            return len({fold_name(t).strip() for t in texts}) == len(texts)
        if len({t.lstrip("-").isdigit() for t in texts}) > 1:
            return False
        return len({float(t) for t in texts}) == len(texts)

    @staticmethod
    def _func_name(node: exp.Expression) -> str:
        return node.sql_name() if isinstance(node, exp.Func) else node.key.upper()

    def _check_ungrouped_columns(self, sel: exp.Select, pii: set[str]) -> None:
        """SQLite ve MySQL: GROUP BY'da olmayan çıplak kolon, gruptan rastgele bir satırın değerini verir.

        Gruplamadan SONRA okunan her yer denetlenir: SELECT listesi, HAVING, ORDER BY, pencere fonksiyonunun girdisi ve
        ilişkili alt sorgunun dış kolonu. Yalnızca toplama fonksiyonunun içi (ve FILTER koşulu) satır satır okunur."""
        if not (sel.args.get("group") or self._is_single_row(sel)) or not self._touches_pii(sel, pii):
            return
        group = self._group_terms(sel)
        if self._pii_fixed_within(sel, group, pii):
            return
        keys = {self._norm(k, sel) for k in group}
        aliases = {p.alias.lower() for p in sel.expressions if isinstance(p, exp.Alias)}

        def free(node: exp.Expression) -> bool:
            if self._norm(node, sel) in keys:
                return False
            if isinstance(node, exp.Query):
                return any(self._reaches_outer(c, sel) and self._norm(c, sel) not in keys for c in node.find_all(exp.Column))
            if isinstance(node, exp.Window):            # pencere gruplanmış satırlarda çalışır: fonksiyonun kendisi toplama sayılmaz
                func, parts = node.this, [c for c in node.iter_expressions() if c is not node.this]
                while isinstance(func, (exp.Filter, exp.IgnoreNulls, exp.RespectNulls, exp.WithinGroup)):
                    parts += [c for c in func.iter_expressions() if c is not func.this]
                    func = func.this
                return any(free(c) for c in [*parts, *func.iter_expressions()])
            if isinstance(node, exp.AggFunc) or (isinstance(node, exp.Filter) and isinstance(node.this, exp.AggFunc)):
                return False
            if isinstance(node, exp.Column):
                # Takma ad ancak kaynaklarda aynı adlı kolon olamazsa takma addır; gösterdiği ifade ayrıca denetlenir
                return bool(node.table) or node.name.lower() not in aliases or self._may_supply(sel, node.name.lower())
            return any(free(c) for c in node.iter_expressions())

        having, order = sel.args.get("having"), sel.args.get("order")
        after_group = [*sel.expressions, *([having.this] if having else []),
                       *self._resolve_terms(order.expressions if order else [], sel), *(sel.args.get("windows") or [])]
        for part in after_group:
            if free(part.unalias()):
                raise GuardViolation(
                    f"PII kolonuna dokunan gruplu sorguda '{part.sql(dialect=self.dialect)}' GROUP BY'da yazılmalı ya da "
                    "MIN/MAX içinde olmalı; yoksa değer satırların geliş sırasına göre seçilir. Kural HAVING, ORDER BY, OVER (...) "
                    "ve alt sorgular için de geçerlidir; alt sorguda kolonları kaynağın takma adıyla niteleyin.")

    def _may_supply(self, sel: exp.Select, name: str) -> bool:
        """SELECT'in kaynaklarından biri bu adda bir kolon veriyor olabilir mi? Gerçek tablonun kolonları bilinmez: evet."""
        for src in self._row_sources(sel):
            outputs = self._source_outputs(src)
            if outputs is None or any(n is None or n == name for n, _ in outputs):
                return True
        return False

    def _reaches_outer(self, col: exp.Column, outer: exp.Select) -> bool:
        """Alt sorgudaki kolon `outer`ın kaynaklarından mı okunuyor? İç kaynaklardan geldiği kesin değilse evet."""
        name, quals = col.name.lower(), [p.name.lower() for p in col.parts[:-1]][-2:]
        sel = col.find_ancestor(exp.Select)
        while sel is not None:
            sources = self._row_sources(sel)
            if sel is outer:
                return (any(self._source_matches(s, quals) for s in sources) or not self._qualifier_resolves(col)
                        if quals else self._may_supply(sel, name))
            if quals:
                found = any(self._source_matches(s, quals) for s in sources)
            else:
                found = any(n == name for s in sources for n, _ in self._source_outputs(s) or [])
            if found or self._query_role(sel) == "satir":           # türetilmiş tablo ve CTE gövdesi dışarıyı görmez
                return False
            sel = sel.find_ancestor(exp.Select)
        return False

    def _qualifier_resolves(self, col: exp.Column) -> bool:
        quals = [p.name.lower() for p in col.parts[:-1]][-2:]
        return not quals or any(self._source_matches(s, quals) for sources in self._visible_scopes(col) for s in sources)

    def _require_order_free(self, node: exp.Expression, sel: exp.Expression,
                            keys: list[exp.Expression], pii: set[str], what: str) -> None:
        if not self._touches_pii(node, pii):
            return
        hint = ("Döndürülen bütün PII dışı kolonları ORDER BY'a ekleyin; satır numarası yerine RANK() ya da "
                "DENSE_RANK() da kullanılabilir.")
        if not isinstance(sel, exp.Select):
            raise GuardViolation(f"PII kolonuna dokunan sorguda {what} yalnızca düz SELECT üzerinde kullanılabilir.")
        normed = {self._norm(k, sel) for k in keys}
        for proj in sel.expressions:
            body = proj.unalias()
            if self._fixed_by(body, normed, sel):
                continue
            if isinstance(body, exp.Column) and body.name.lower() in pii:
                raise GuardViolation(
                    f"PII kolonuna dokunan sorguda {what} PII kolonu ('{body.name}') döndüremez: hangi kişinin seçileceği "
                    "satırların geliş sırasına bağlıdır. PII kolonunu bu sorgunun SELECT listesinden çıkarın ya da satır "
                    "numarası yerine RANK() / DENSE_RANK() kullanın.")
            raise GuardViolation(
                f"PII kolonuna dokunan sorguda {what} satırların geliş sırasına bağlı: sıralamada eşit kalan "
                f"satırlardan hangisinin '{proj.sql(dialect=self.dialect)}' değerini vereceği PII sırasını "
                f"sızdırabilir. {hint}")

    def _reachable(self, node: exp.Expression) -> list[exp.Expression]:
        """Sorgunun ağacı ve (dolaylı) okuduğu CTE'lerin gövdeleri."""
        out: list[exp.Expression] = []
        todo, seen = [node], {id(node)}
        while todo:
            for n in todo.pop().walk():
                out.append(n)
                cte = self._cte_definition(n) if isinstance(n, exp.Table) and not n.db else None
                if cte is not None and id(cte) not in seen:
                    seen.add(id(cte))
                    todo.append(cte.this)
        return out

    def _touches_pii(self, node: exp.Expression | None, pii: set[str]) -> bool:
        return node is not None and bool(self._pii_refs(self._reachable(node), pii))

    @staticmethod
    def _pii_refs(nodes: list[exp.Expression], pii: set[str]) -> set[str]:
        """Satır sırasını etkileyebilecek PII başvuruları; COUNT içindekiler etkilemez."""
        out = set()
        for n in nodes:
            if isinstance(n, exp.Join):
                out |= {u.name.lower() for u in n.args.get("using") or []} & pii
            if isinstance(n, exp.Column) and n.name.lower() in pii:
                p = n.parent.parent if isinstance(n.parent, exp.Distinct) else n.parent
                if not isinstance(p, PII_SAFE_AGGS):
                    out.add(n.name.lower())
        return out

    def _pii_fixed_within(self, sel: exp.Select, part: list[exp.Expression], pii: set[str]) -> bool:
        """Bölüm (PARTITION BY / GROUP BY) içinde sorgunun dokunduğu her PII sabit mi? Tekilleştirme kalıbı:
        `ROW_NUMBER() OVER (PARTITION BY tckn ORDER BY tarih)`. Yalnızca tek tablodan okuyan sorguda bilinebilir."""
        nodes = self._reachable(sel)
        refs = self._pii_refs(nodes, pii)
        if not refs:
            return True
        tables = [n for n in nodes if isinstance(n, exp.Table) and (n.db or self._cte_definition(n) is None)]
        if len(tables) != 1 or any(isinstance(n, (exp.Join, exp.Lateral)) for n in nodes):
            return False
        return refs <= {c.name.lower() for c in part if isinstance(c, exp.Column) and self._is_real_pii_column(c)}

    @staticmethod
    def _is_single_row(sel: exp.Select) -> bool:
        """GROUP BY'sız toplama tek satır döndürür."""
        return not sel.args.get("group") and any(
            a.find_ancestor(exp.Window, exp.Select) is sel for p in sel.expressions for a in p.find_all(exp.AggFunc))

    @staticmethod
    def _resolve_terms(terms: list[exp.Expression], sel: exp.Expression) -> list[exp.Expression]:
        """ORDER BY terimleri; konum ve takma ad, gösterdiği projeksiyona çevrilir (takma ad kolon adından önce gelir)."""
        projections = sel.selects if isinstance(sel, exp.Query) else []
        out = []
        for t in terms:
            e = t.this if isinstance(t, exp.Ordered) else t
            if isinstance(e, exp.Literal) and e.is_int:
                out += [p.unalias() for p in projections[int(e.name) - 1:int(e.name)] if int(e.name) > 0]
                continue
            named = [p.unalias() for p in projections if isinstance(e, exp.Column) and not e.table
                     and p.alias_or_name.lower() == e.name.lower()]
            out += (named if len(named) == 1 else []) if named else [e]
        return out

    @staticmethod
    def _group_terms(sel: exp.Select) -> list[exp.Expression]:
        """GROUP BY terimleri. Takma ad mı kolon mu sayılacağı motora göre değiştiği için farklı bir ifadenin takma
        adı olan ad anahtar sayılmaz. ROLLUP/CUBE terimleri de sayılmaz."""
        group = sel.args.get("group")
        out = []
        for e in group.expressions if group else []:
            if isinstance(e, exp.Literal) and e.is_int:
                out += [p.unalias() for p in sel.selects[int(e.name) - 1:int(e.name)] if int(e.name) > 0]
            elif not (isinstance(e, exp.Column) and any(
                    isinstance(p, exp.Alias) and p.alias.lower() == e.name.lower()
                    and not (isinstance(p.this, exp.Column) and p.this.name.lower() == e.name.lower())
                    for p in sel.selects)):
                out.append(e)
        return out

    def _raw_group_terms(self, sel: exp.Select) -> list[exp.Expression]:
        """GROUP BY'da yazan her terim: ROLLUP/CUBE içindekiler ve takma adın gösterdiği ifade dahil."""
        group = sel.args.get("group")
        if group is None:
            return []
        terms = list(group.expressions)
        for key in ("grouping_sets", "cube", "rollup"):
            for g in group.args.get(key) or []:
                terms += [t for e in getattr(g, "expressions", []) for t in (e.expressions if isinstance(e, exp.Tuple) else [e])]
        return self._resolve_terms(terms, sel)

    def _norm(self, node: exp.Expression, sel: exp.Expression) -> str:
        """İfade karşılaştırması için metin; tek kaynaklı sorguda `m.kolon` ile `kolon` aynıdır."""
        node = node.copy()
        while isinstance(node, exp.Paren):
            node = node.this
        single = not sel.args.get("joins") and not sel.args.get("laterals")
        for c in node.find_all(exp.Column):
            if single and not isinstance(c.this, exp.Star):
                for part in ("table", "db", "catalog"):
                    c.set(part, None)
        return node.sql(dialect=self.dialect, normalize=True).lower()

    def _fixed_by(self, node: exp.Expression, keys: set[str], sel: exp.Expression) -> bool:
        """İfadenin değeri anahtarlarla belirleniyor mu?"""
        if self._norm(node, sel) in keys:
            return True
        if isinstance(node, (exp.Column, exp.Query, exp.Subquery)):
            return False
        if isinstance(node, exp.Window):                # pencere fonksiyonunun kendisi değil, girdileri belirli olmalı
            func = node.this.this if isinstance(node.this, exp.Filter) else node.this
            parts = [*func.iter_expressions(), *(c for c in node.iter_expressions() if c is not node.this)]
            parts += [node.this.expression] if isinstance(node.this, exp.Filter) else []
            return all(self._fixed_by(c, keys, sel) for c in parts)
        return not isinstance(node, exp.AggFunc) and all(self._fixed_by(c, keys, sel) for c in node.iter_expressions())

    def _pii_context_ok(self, col: exp.Column, root: exp.Expression, pii: set[str]) -> bool:
        p = col.parent
        if isinstance(p, PII_SAFE_AGGS):
            return True
        if isinstance(p, exp.Distinct) and isinstance(p.parent, PII_SAFE_AGGS):
            return True
        if isinstance(p, exp.Is) and isinstance(p.expression, exp.Null):
            return True
        if isinstance(p, LITERAL_COMPARE):
            # Yalnızca PII kolonu = PII kolonu (ör. a.tckn = b.tckn). Karşı taraf PII olmayan
            # bir kolon olursa, ajanın ürettiği bir değerle üyelik testi yapılabilir.
            # Sıralama operatörleri (<, >, <=, >=) self-join ile sıra/rank sızdırır.
            # Adın PII kümesinde olması yetmez: ajan kendi değerine aynı takma adı verebilir (#51).
            return (self._is_pii_pair(p, pii) and self._is_real_pii_column(p.this)
                    and self._is_real_pii_column(p.expression))
        if isinstance(p, exp.Group):
            return True
        if isinstance(p, exp.Window) and col.arg_key == "partition_by":
            return True
        if isinstance(p, exp.Length):
            return True
        if self._is_length_text_cast(p) and col.arg_key == "this":
            # SQL Server LEN(x) → sqlglot: LENGTH(CAST(x AS TEXT)) (#34). Doğrudan LENGTH altındaki
            # TEXT dönüşümü saydamdır; sonuç yine yalnızca uzunluktur. Açık CAST(pii AS ...) bu yola
            # girmez: kolonun ebeveyni o zaman LENGTH'in altındaki dönüşüm değil, kullanıcının CAST'idir.
            return True
        # İç sorgu projeksiyonu (çıplak kolon ya da alias): yalnızca sonucu satır kaynağı olan sorguda. Değer
        # olarak kullanılan alt sorguda (skaler, IN, ANY, ARRAY) kolon adı kaybolur, takip biter (#50).
        if self._is_inner_projection(col, root):
            return self._query_role(col.find_ancestor(exp.Select)) != "deger"
        return False

    @staticmethod
    def _is_inner_projection(col: exp.Column, root: exp.Expression) -> bool:
        p = col.parent
        sel = p.parent if isinstance(p, exp.Alias) else p
        return isinstance(sel, exp.Select) and sel is not root and (
            (isinstance(p, exp.Alias) and p.arg_key == "expressions") or col.arg_key == "expressions")

    @staticmethod
    def _is_pii_pair(node: exp.Expression | None, pii: set[str]) -> bool:
        """PII adlı kolon = / <> PII adlı kolon mu? (yalnızca ada bakar)"""
        return (isinstance(node, PII_JOIN_COMPARE)
                and isinstance(node.this, exp.Column) and isinstance(node.expression, exp.Column)
                and node.this.name.lower() in pii and node.expression.name.lower() in pii)

    @staticmethod
    def _is_length_text_cast(node: exp.Expression) -> bool:
        """LENGTH(CAST(... AS TEXT)) içindeki dönüşüm mü? (sqlglot SQL Server LEN'i böyle ayrıştırır.)"""
        return (type(node) is exp.Cast
                and isinstance(node.parent, exp.Length) and node.arg_key == "this"
                and isinstance(node.to, exp.DataType) and node.to.this == exp.DataType.Type.TEXT
                and not node.to.expressions)

    def _has_row_source(self, sel: exp.Select) -> bool:
        """SELECT tablo kadar satır üretebilecek bir kaynaktan mı okuyor? FROM'suz SELECT ve Oracle'da
        yalnızca DUAL'dan okuyan SELECT tek satırdır."""
        if sel.args.get("from_") is None and not sel.args.get("joins"):
            return False
        return not self._is_oracle_dual_only(sel)

    def _is_oracle_dual_only(self, sel: exp.Select) -> bool:
        """Oracle: SELECT'in tek kaynağı şemasız DUAL mı (tam olarak bir satır)?

        Temkinli: yalnızca projeksiyon, FROM, WHERE ve WITH bulunabilir (CONNECT BY satır üretir; join,
        PIVOT, ORDER/GROUP vb. yok); tablo düğümünde yalnızca ad ve alias olabilir (SAMPLE vb. yok); DUAL
        adlı görünür bir CTE varsa o CTE okunur, tek satır değildir. Şemayla yazılan sys.dual zaten
        şema kuralına takılır. Kalan durumda bile DUAL'ın kolonları toplama dışında kullanılamaz."""
        if not self.oracle:
            return False
        if {k for k, v in sel.args.items() if v} - {"expressions", "from_", "where", "with_"}:
            return False
        t = sel.args["from_"].this
        if not isinstance(t, exp.Table) or {k for k, v in t.args.items() if v} - {"this", "alias"}:
            return False
        if t.name.lower() != "dual" or t.args.get("db") or t.args.get("catalog"):
            return False
        return not self._is_cte_reference(t)

    def _check_aggregate_select(self, sel: exp.Select, outermost: bool) -> None:
        where = "En dış SELECT" if outermost else "Skaler alt sorgu"
        if sel.args.get("group"):
            raise GuardViolation(
                f"{where} GROUP BY içeremez (çok satır döner). Gruplu analizi CTE içinde yapıp dışarıda "
                "COUNT/SUM ile özetleyin; dağılım için value_distribution aracını kullanın.")
        if sel.args.get("having"):
            raise GuardViolation(
                f"{where} HAVING içeremez (filtreyi CTE veya WHERE içinde kurun).")
        for proj in sel.expressions:
            if isinstance(proj, exp.Star) or (isinstance(proj, exp.Column) and isinstance(proj.this, exp.Star)):
                raise GuardViolation(f"{where} '*' içeremez.")
            body = proj.this if isinstance(proj, exp.Alias) else proj
            # Projeksiyon içindeki skaler alt sorgular kendi başına doğrulanır
            subqueries = list(body.find_all(exp.Subquery))
            for sq in subqueries:
                inner = sq.this
                if not isinstance(inner, exp.Select):
                    raise GuardViolation(f"{where}: alt sorgu SELECT olmalı.")
                self._check_aggregate_select(inner, outermost=False)
            for win in body.find_all(exp.Window):
                if not any(win.find_ancestor(exp.Subquery) is sq for sq in subqueries):
                    raise GuardViolation(f"{where} pencere fonksiyonu (OVER) içeremez.")
            for col in body.find_all(exp.Column):
                if any(col.find_ancestor(exp.Subquery) is sq for sq in subqueries):
                    continue
                if not self._under_allowed_agg(col, body):
                    raise GuardViolation(
                        f"{where}: '{col.sql(dialect=self.dialect)}' bir toplama fonksiyonu içinde değil. "
                        "Yalnızca COUNT/SUM/AVG/MIN/MAX/STDDEV/VARIANCE/APPROX_DISTINCT sonuçları dönebilir.")
            for agg in body.find_all(exp.AggFunc):
                if any(agg.find_ancestor(exp.Subquery) is sq for sq in subqueries):
                    continue
                if not isinstance(agg, ALLOWED_OUTER_AGGS):
                    raise GuardViolation(
                        f"{where}: {agg.sql_name()} toplama fonksiyonu sonuç olarak döndürülemez "
                        "(değer listesi/örnek değer sızdırabilir).")
        # FROM/JOIN varsa projeksiyonda en az bir toplama fonksiyonu olmalı: yoksa (SELECT 1 FROM t,
        # SELECT (SELECT COUNT(*) FROM x) FROM t) tablo kadar satır döner ve sorgu çalışma anında
        # max_rows hatasına düşer. Bunu guard aşamasında açıklayıcı biçimde reddet. Oracle'da yalnızca
        # DUAL'dan okuyan SELECT FROM'suz SELECT gibidir (tek satır; 23 öncesinde FROM zorunlu, #39).
        if self._has_row_source(sel):
            has_agg = any(agg.find_ancestor(exp.Select) is sel
                          for proj in sel.expressions for agg in proj.find_all(*ALLOWED_OUTER_AGGS))
            if not has_agg:
                raise GuardViolation(
                    f"{where} FROM içeriyor ama projeksiyonda toplama fonksiyonu yok (tablo kadar satır döner). "
                    "Sonucu COUNT/SUM/AVG/MIN/MAX/STDDEV/VARIANCE/APPROX_DISTINCT ile özetleyin, "
                    "ör. SELECT COUNT(*) FROM ...")

    # ---------- run_check_min_rows (değer agregatları için en az satır) ----------
    @staticmethod
    def _projection_value_aggs(root: exp.Select) -> list[exp.AggFunc]:
        """En dış projeksiyondaki (içindeki skaler alt sorgular dahil) değer agregatları."""
        return [a for proj in root.expressions for a in proj.find_all(*VALUE_OUTER_AGGS)]

    @staticmethod
    def _in_condition_position(col: exp.Column, stop: exp.Expression) -> bool:
        """Kolon değeri sonuca taşımıyor, yalnızca bir koşulun parçası mı (WHEN/IF koşulu, karşılaştırma)?"""
        node = col
        while node is not stop and node.parent is not None:
            parent = node.parent
            if isinstance(parent, _cls("Predicate", "Connector", "Not")):
                return True
            if isinstance(parent, exp.If) and node.arg_key == "this":
                return True
            if isinstance(parent, _cls("Nullif")) and node.arg_key == "expression":
                return True
            node = parent
        return False

    def check_conditional_value_aggs(self, root: exp.Select) -> None:
        """run_check_min_rows etkinken değer agregatının argümanında koşullu seçim yasak.

        `SUM(CASE WHEN id = 42 THEN tutar ELSE 0 END)` ya da `SUM(tutar * (id = 42))` tüm tablo
        üzerinde çalışır, satır sayısı eşiği geçer ama değer tek satırdan gelir. Yalnızca sabit
        dönen sayım kalıbı (`SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END)`) izinli kalır; koşullu
        değer için `FILTER (WHERE ...)` ya da WHERE kullanılmalı (onların satır sayısı ölçülür)."""
        for agg in self._projection_value_aggs(root):
            arg = agg.this
            if not isinstance(arg, exp.Expression) or not arg.find(*CONDITIONAL_NODES):
                continue
            if any(not self._in_condition_position(c, arg) for c in arg.find_all(exp.Column)):
                raise GuardViolation(
                    f"run_check_min_rows etkin: değer agregatı '{agg.sql(dialect=self.dialect)}' içinde koşullu "
                    "seçim (CASE/IF/NULLIF/karşılaştırma) kullanılamaz; değer tek bir satırdan gelebilir. "
                    "Koşulu WHERE ya da FILTER (WHERE ...) ile yazın.")

    def value_agg_row_counts(self, root: exp.Select) -> list[exp.Expression]:
        """Her değer agregatı için, değere katkı veren satır sayısını ölçen gizli ifade.

        AGG(x) -> COUNT(x) (NULL'lar katkı vermez); AGG(x) FILTER (WHERE c) -> COUNT(x) FILTER (WHERE c).
        Agregat skaler bir alt sorgudaysa sayım aynı alt sorgunun kopyasıyla yapılır; FROM'suz
        SELECT'teki (Oracle'da yalnızca DUAL'dan okuyan SELECT dahil) agregatlar (tek sabit satır)
        atlanır, içlerindeki alt sorgular ayrıca sayılır."""
        out: list[exp.Expression] = []
        for agg in self._projection_value_aggs(root):
            sel = agg.find_ancestor(exp.Select)
            arg = agg.this
            if sel is None or not isinstance(arg, exp.Expression):
                continue
            if not self._has_row_source(sel):
                continue
            cnt: exp.Expression = exp.Count(this=arg.copy())
            if isinstance(agg.parent, exp.Filter):
                cnt = exp.Filter(this=cnt, expression=agg.parent.expression.copy())
            if sel is root:
                out.append(cnt)
            else:
                q = sel.copy()
                q.set("expressions", [cnt])
                out.append(exp.Subquery(this=q))
        return out

    @staticmethod
    def _under_allowed_agg(col: exp.Column, stop: exp.Expression) -> bool:
        node = col.parent
        while node is not None:
            if isinstance(node, ALLOWED_OUTER_AGGS):
                return True
            if isinstance(node, exp.Filter):   # COUNT(*) FILTER (WHERE ...)
                return True
            if node is stop:
                break
            node = node.parent
        return False
