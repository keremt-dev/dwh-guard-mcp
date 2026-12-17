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
     kolon = kolon / kolon <> kolon (join; <, > gibi sıralama karşılaştırması yok), GROUP BY, PARTITION BY / ORDER BY, LENGTH(...),
     iç sorgu projeksiyonu (alias'ı da PII sayılır). Literal ile karşılaştırma,
     LIKE/IN/BETWEEN, MIN/MAX, fonksiyon içine sarma YASAK.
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

import re
from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp
from sqlglot.dialects.dialect import Dialect
from sqlglot.tokens import TokenType


class GuardViolation(Exception):
    pass


def _cls(*names):
    return tuple(getattr(exp, n) for n in names if hasattr(exp, n))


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
PII_JOIN_COMPARE = _cls("EQ", "NEQ", "NullSafeEQ", "NullSafeNEQ")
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
SESSION_INFO_NODES = tuple(
    getattr(exp, n) for n in dir(exp)
    if isinstance(getattr(exp, n), type) and issubclass(getattr(exp, n), exp.Expression)
    and ((n.startswith("Current") and n not in _TIME_NODES)
         or n in ("SessionUser", "SessionParameter", "Parameter", "DatabaseProperty", "CatalogProperty")))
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
        self.pii_res = [re.compile(p) for p in pii_patterns]
        # Açık listedeki kolonlar (schema.tablo.kolon) -> SQL'de yalnızca ada göre eşlenir (temkinli)
        self.pii_names = {c.split(".")[-1].lower() for c in pii_columns}
        self.pii_qualified = {c.lower() for c in pii_columns}
        self.allowed_schemas = {s.lower() for s in allowed_schemas}
        self.default_schema = (default_schema or "").lower() or None
        self._default_schema_raw = default_schema or None      # niteleme için: yazıldığı gibi

    # ---------- PII sınıflandırma ----------
    def is_pii_name(self, name: str) -> bool:
        n = name.lower()
        return n in self.pii_names or any(r.search(n) for r in self.pii_res)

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
        pii = self._collect_pii_names(tree)
        self._check_membership_oracles(tree, pii)
        self._check_pii_usage(tree, pii)
        self._check_aggregate_select(tree, outermost=True)
        self._check_function_allowlist(tree)     # en sonda: daha özgül ret nedenleri önce gelsin

        literals = {lit.this for lit in tree.find_all(exp.Literal) if lit.is_string}
        has_val = any(isinstance(a, VALUE_OUTER_AGGS) for a in tree.find_all(exp.AggFunc))
        has_from = self._has_row_source(tree)
        return GuardResult(
            sql=tree.sql(dialect=self.dialect),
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
        for tok in Dialect.get_or_raise(self.dialect).tokenize(tree.sql(dialect=self.dialect)):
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

    @staticmethod
    def _is_cte_reference(t: exp.Table) -> bool:
        """Şemasız tablo adı, bu noktadan GÖRÜNEN bir CTE mi?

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
                        return True
            else:
                w = node.args.get("with_")
                if isinstance(w, exp.With) and child is not w and any(
                        c.alias_or_name.lower() == name for c in w.expressions):
                    return True
            child, node = node, node.parent
        return False

    _check_tables = check_tables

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

    def _check_pii_usage(self, tree: exp.Expression, pii: set[str]) -> None:
        for col in tree.find_all(exp.Column):
            if col.name.lower() not in pii:
                continue
            if not self._pii_context_ok(col, tree, pii):
                ctx = type(col.parent).__name__ if col.parent else "?"
                raise GuardViolation(
                    f"PII kolonu '{col.name}' bu bağlamda kullanılamaz ({ctx}). PII kolonları yalnızca "
                    "COUNT/COUNT(DISTINCT), IS [NOT] NULL, kolon=kolon join, GROUP BY, PARTITION BY, "
                    "LENGTH() ve iç sorgu projeksiyonunda kullanılabilir.")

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
            return (isinstance(p, PII_JOIN_COMPARE)
                    and isinstance(p.this, exp.Column) and isinstance(p.expression, exp.Column)
                    and p.this.name.lower() in pii
                    and p.expression.name.lower() in pii)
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
        # İç sorgu projeksiyonu (çıplak kolon ya da alias): en dış SELECT değilse izinli
        sel = p.parent if isinstance(p, exp.Alias) else p
        if isinstance(sel, exp.Select) and sel is not root and (
                (isinstance(p, exp.Alias) and p.arg_key == "expressions") or col.arg_key == "expressions"):
            return True
        return False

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
