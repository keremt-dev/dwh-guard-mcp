// Danışman çalışma alanı. Sunucudan gelen her metin textContent ile yazılır (bkz. ortak.js).
import { $, api, closed, debounce, el, empty, fmtValue, initShell, lineChart, loader, nf, pf, pill, showError, sqlBox, table } from "/ortak.js";
import { deltas, findingsPage } from "/bulgular.js";

let me = { baglantilar: [] };
let conn = { ad: null, semalar: null };      // seçili bağlantı; tek bağlantılı kurulumda adı yoktur
const tool = (name, args) => api("/api/arac/" + name, conn.ad && name !== "find_dq_pattern" ? { ...args, connection: conn.ad } : args);
const failed = (r) => r.durum === "REDDEDILDI" || r.durum === "HATA";
const reasonOf = (r) => r.neden || r.hata || "Bilinmeyen neden";
const codes = (list) => el("div", { class: "row" }, list.map((c) => el("code", { class: "chip", text: c })));
const facts = (rows) => el("dl", { class: "facts" }, rows.map(([k, v]) => el("div", {}, el("dt", { text: k }), el("dd", {}, v instanceof Node ? v : String(v)))));
let goTo = () => {};
let findings = null;
const onSwitch = [];                         // bağlantı değişince yenilenecek sayfalar

// ---------------------------------------------------------------- kontrol
const form = $("kontrol"), result = $("sonuc"), note = $("sql-not");

/** Satır numaraları; satırlar kaydırılmaz (wrap=off), bu yüzden numara satırla hizalı kalır. */
function numberLines() {
  const gutter = $("satir-no"), n = form.elements.sql.value.split("\n").length;
  gutter.textContent = Array.from({ length: Math.max(n, 1) }, (_, i) => i + 1).join("\n");
  gutter.scrollTop = form.elements.sql.scrollTop;
}
function setSql(sql) {
  form.elements.sql.value = sql;
  numberLines();
}
/** SQL'i editöre koyar; yazılmış bir sorgu varsa geri getirilebilir. */
function fillEditor(sql, text, extra = {}) {
  const old = form.elements.sql.value;
  setSql(sql);
  for (const [k, v] of Object.entries(extra)) form.elements[k].value = v;
  note.replaceChildren(text + " ");
  if (old.trim() && old !== sql) {
    note.append(el("button", { type: "button", class: "linkbtn", text: "Önceki sorguyu geri getir", onclick: () => {
      setSql(old);
      note.hidden = true;
      form.elements.sql.focus();
    } }));
  }
  note.hidden = false;
  form.elements.sql.focus();
}
const uses = (r) => (r.izinli_kullanim ? el("div", { class: "stack tight" }, el("span", { class: "small muted", text: "Bu kolonla yapabilecekleriniz" }), codes(r.izinli_kullanim)) : null);
const planOf = (r) => (r.plan && r.plan.length ? el("details", {}, el("summary", { text: "Sorgu planı" }), el("pre", { tabindex: "0", text: r.plan.join("\n") })) : null);

/** Sonuç bloğu. Siyah blok sunucuda kalan veridir; `open` varsa içindeki tek açıklıkta gösterilir.
 *  kind: good | stop | bad | warn; plan: hiçbir şey çalışmadıysa blok açık renktir. */
function showResult(kind, status, title, ms, { open = null, plan = false } = {}, ...body) {
  result.className = "slab stack" + (plan ? " plan" : "");
  result.replaceChildren(el("div", { class: "row" }, el("h2", { text: title }),
    el("div", { class: "row" }, pill(kind, status), ms === null ? null : el("span", { class: "small muted", text: nf.format(ms) + " ms" + (conn.ad ? ", bağlantı: " + conn.ad : "") }))),
    ...(open ? [el("div", { class: "open" }, open)] : []), ...body.filter(Boolean));
  if (result.getBoundingClientRect().top > innerHeight * 0.85) result.scrollIntoView({ block: "nearest" });
}
function idle() {
  result.className = "slab idle";
  result.replaceChildren(el("p", { class: "muted", text: "Sonuç burada açılır. Sorgunun okuduğu satırlar sunucuda kalır." }));
}
function values(o) {
  const items = Object.entries(o);
  if (items.length > 4) return table([{ t: "Alan" }, { t: "Değer", num: true }], items.map(([k, v]) => [k, fmtValue(v)]), "Kontrol sonucu");
  return el("div", { class: "big" + (items.length === 1 ? " tek" : "") }, items.map(([k, v]) => el("div", {}, el("span", { class: "mono", text: k }), el("strong", { text: fmtValue(v) }))));
}
/** Kaydedilen bulgunun önceki ölçümle farkı. */
async function comparison(b) {
  const d = await api("/api/findings?" + new URLSearchParams({ q: b.ad, ...(conn.ad ? { connection: conn.ad } : {}) }));
  const f = (d.bulgular || []).find((x) => x.ad === b.ad);
  if (!f) return el("p", { class: "compare", text: "Bulgu kaydedildi." });
  const open = el("button", { type: "button", class: "linkbtn", text: "Bulgu geçmişini aç", onclick: () => goTo("/bulgular", b.ad) });
  if (f.olcum_sayisi < 2) return el("div", { class: "compare" }, el("p", { text: "İlk ölçüm kaydedildi. Aynı adla yeniden çalıştırınca değişim burada görünür." }), open);
  const prev = f.gecmis[f.gecmis.length - 2].sonuc, keys = Object.keys(f.sonuc).filter((k) => typeof prev[k] === "number");
  const lines = keys.slice(0, 6).map((k) => el("span", { text: `${Object.keys(f.sonuc).length > 1 ? k + ": önceki" : "Önceki"} ölçümde ${fmtValue(prev[k])} idi. ` }));
  const box = el("div", { class: "compare" }, el("p", {}, lines), el("div", {}, deltas(f)));
  if (keys.length === 1) {
    const chart = el("div", { class: "chart" }), pts = f.gecmis.filter((m) => typeof m.sonuc[keys[0]] === "number").map((m) => ({ v: m.sonuc[keys[0]], t: m.ts, note: m.amac }));
    box.append(chart);
    box.draw = () => lineChart(chart, pts, `${keys[0]}: ilk ölçümde ${fmtValue(pts[0].v)}, son ölçümde ${fmtValue(pts[pts.length - 1].v)}`);
  }
  box.append(open);
  return box;
}
async function run(checkOnly) {
  const sql = form.elements.sql.value.trim();
  if (!sql) {
    form.elements.sql.focus();
    return () => showResult("", "Boş", "Önce bir SQL yazın", null, { plan: true });
  }
  if (checkOnly) {
    const r = await tool("validate_sql", { sql });
    return () => {
      if (failed(r)) return showResult(r.durum === "HATA" ? "bad" : "stop", r.durum === "HATA" ? "Hata" : "Reddedildi", "Sorgu denetlenemedi", r.sure_ms, {}, el("p", { text: reasonOf(r) }), uses(r));
      const good = r.sozdizimi === "OK" && r.derleme !== "HATA" && r.run_check_uyumlu;
      showResult(good ? "good" : "warn", good ? "Uygun" : "Uygun değil", "Denetim sonucu", r.sure_ms, { plan: true },
        facts([["Sözdizimi", r.sozdizimi], ["Derleme", r.derleme || "yapılmadı"], ["Kontrol kuralları", r.run_check_uyumlu === undefined ? "bakılmadı" : r.run_check_uyumlu ? "uygun" : "uygun değil"]]),
        r.hata ? el("p", { text: r.hata }) : null, r.run_check_nedeni ? el("p", { text: r.run_check_nedeni }) : null, uses(r),
        planOf(r), r.plan_notu ? el("p", { class: "small muted", text: r.plan_notu }) : null,
        el("p", { class: "small muted", text: "Sorgu çalıştırılmadı; yalnızca derlendi." }));
    };
  }
  const r = await tool("run_check", { sql, purpose: form.elements.purpose.value.trim(), record_as: form.elements.record_as.value.trim() });
  if (r.durum !== "OK") {
    const rejected = r.durum === "REDDEDILDI";
    return () => showResult(rejected ? "stop" : "bad", rejected ? "Reddedildi" : "Hata", rejected ? "Sorgu çalıştırılmadı" : "Sorgu hata verdi", r.sure_ms, {},
      el("p", { text: reasonOf(r) }), uses(r), el("p", { class: "small muted", text: "Bu deneme denetim kaydına yazıldı." }));
  }
  const b = r.bulgu;
  const compared = b && b.kaydedildi ? await comparison(b).catch(() => el("p", { text: "Bulgu kaydedildi; önceki ölçüm okunamadı." })) : null;
  return () => {
    showResult("good", "Çalıştı", "Yalnızca bu döndü", r.sure_ms, { open: [values(r.sonuc), compared].filter(Boolean) },
    b && !b.kaydedildi ? el("p", { text: "Bulgu kaydedilmedi: " + b.neden }) : null, r.kolon_notu ? el("p", { class: "small muted", text: r.kolon_notu }) : null,
    el("details", {}, el("summary", { text: "Çalıştırılan SQL" }), sqlBox(r.calistirilan_sql)));
    if (compared && compared.draw) compared.draw();                       // genişlik sayfaya eklenince bellidir
  };
}

function check() {
  const load = loader(result, run);
  onSwitch.push(idle);
  idle();
  numberLines();
  const start = async (checkOnly) => {
    const buttons = form.querySelectorAll("button.btn");
    buttons.forEach((b) => { b.disabled = true; });
    try { await load(checkOnly); } finally { buttons.forEach((b) => { b.disabled = false; }); }
  };
  form.addEventListener("submit", (e) => { e.preventDefault(); start(false); });
  $("denetle").addEventListener("click", () => start(true));
  form.elements.sql.addEventListener("input", numberLines);
  form.elements.sql.addEventListener("scroll", () => { $("satir-no").scrollTop = form.elements.sql.scrollTop; });
  form.elements.sql.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); form.requestSubmit(); } });

  const box = $("kaliplar"), hint = empty("Ne denetlemek istediğinizi yazın; hazır SQL kalıpları listelenir.");
  const search = loader(box, async () => {
    const query = $("kalip-ara").value.trim();
    if (!query) return () => box.replaceChildren(hint);
    const r = await tool("find_dq_pattern", { query, top_k: 5 });
    return () => box.replaceChildren(...(r.kaliplar && r.kaliplar.length ? r.kaliplar.map((k) => el("div", { class: "row item" },
      el("div", { class: "grow" }, el("h3", { text: k.baslik }), el("p", { class: "muted", text: k.aciklama.replaceAll("`", "") })),
      el("button", { type: "button", class: "linkbtn", text: "Kullan", "aria-label": k.baslik + " kalıbını kullan",
        onclick: () => fillEditor(k.sql, "Kalıp örnek tabloları kullanır; tablo ve kolon adlarını kendi tablonuza göre değiştirin.") }))) : [empty(failed(r) ? reasonOf(r) : "Bu sözcüklere uyan kalıp yok.")]));
  });
  $("kalip-ara").addEventListener("input", debounce(search, 400));
  search();
}

// ---------------------------------------------------------------- keşif
function explore() {
  const list = $("tablolar"), detail = $("tablo"), side = $("kolon"), pick = document.querySelector("#sema-sec select");
  const schema = () => pick.value || undefined;
  let current = null, currentCol = null, nulls = {}, cols = [];

  const load = loader(list, async () => {
    const r = await tool("browse_tables", { schema: schema(), contains: $("tablo-ara").value.trim() });
    return () => {
      if (failed(r)) return list.replaceChildren(empty(reasonOf(r)));
      list.replaceChildren(...(r.tablolar.length ? r.tablolar.map((t) => el("button", { type: "button", class: "listbtn", "data-ad": t.ad, "aria-current": String(t.ad === current), onclick: () => openTable(t) },
        el("span", { class: "mono", text: t.ad }), el("span", { class: "small muted", text: t.eslesen.length ? t.eslesen.join(", ") : t.tur === "view" ? "view" : nf.format(t.kolon) + " kolon" }))) : [empty("Tablo bulunamadı.")]));
      $("tablo-sayi").textContent = r.kesildi ? `${nf.format(r.toplam)} tablodan ilk ${nf.format(r.tablolar.length)} tanesi gösteriliyor. Aramayla daraltın.` : `${nf.format(r.toplam)} tablo`;
      if (!current && r.tablolar.length) openTable(r.tablolar[0]);
    };
  });
  const loadTable = loader(detail, async (t) => {
    const r = await tool("describe_table", { schema: schema(), table: t.ad });
    return () => {
      if (failed(r)) return detail.replaceChildren(el("h2", { text: t.ad }), el("p", { text: reasonOf(r) }));
      cols = r.kolonlar;
      drawTable(t, r);
    };
  });
  function openTable(t) {
    current = t.ad;
    currentCol = null;
    nulls = {};
    side.hidden = true;
    detail.hidden = false;
    for (const b of list.querySelectorAll("button")) b.setAttribute("aria-current", String(b.dataset.ad === current));
    loadTable(t);
  }
  function drawTable(t, r) {
    const status = el("span", { class: "small muted", role: "status" });
    const nullBtn = el("button", { type: "button", class: "btn", text: "Boş oranlarını hesapla", onclick: async () => {
      nullBtn.disabled = true;
      status.textContent = "Tablo sayılıyor…";
      try {
        const p = await tool("profile_table", { schema: schema(), table: t.ad });
        if (current !== t.ad) return;
        if (failed(p)) { status.textContent = reasonOf(p); return; }
        nulls = p.bos_orani;
        status.textContent = nf.format(p.satir_sayisi) + " satır" + (p.okunamayan.length ? ". Kişisel veri kolonları birlikte sayılamadı; kolonu seçerek deneyin." : "");
        drawColumns();
      } catch (err) { status.textContent = err.message; } finally { nullBtn.disabled = false; }
    } });
    const fks = r.yabanci_anahtarlar.map((f) => `${f.kolonlar.join(", ")} → ${f.referans}`).join("; ");
    const view = el("details", { hidden: t.tur !== "view" }, el("summary", { text: "View tanımı" }));
    view.addEventListener("toggle", async () => {
      if (!view.open || view.children.length > 1) return;
      const d = await tool("get_view_definition", { schema: schema(), view: t.ad }).catch((err) => ({ durum: "HATA", hata: err.message }));
      view.append(el("pre", { tabindex: "0", text: failed(d) ? reasonOf(d) : d.tanim || "Tanım okunamadı." }));
    });
    detail.replaceChildren(el("h2", { class: "mono", text: r.tablo }),
      el("p", { class: "small muted", text: `Birincil anahtar: ${r.birincil_anahtar.join(", ") || "yok"}.${fks ? ` Yabancı anahtar: ${fks}.` : ""} Profili için kolon adını seçin.` }),
      el("div", { class: "row" }, nullBtn, status), el("div", { id: "kolonlar" }), view);
    drawColumns();
  }
  function drawColumns(focus) {
    $("kolonlar").replaceChildren(table([{ t: "Kolon" }, { t: "Tip" }, { t: "Koruma" }, { t: "Boş", num: true }], cols.map((c) => ({
      selected: c.ad === currentCol,
      cells: [el("button", { type: "button", class: "linkbtn mono", text: c.ad, "aria-label": c.ad + " profilini göster", "aria-pressed": String(c.ad === currentCol), onclick: () => openColumn(c) }),
        c.tip, c.pii ? closed("Kişisel veri") : "Açık", nulls[c.ad] === undefined || nulls[c.ad] === null ? "—" : pf.format(nulls[c.ad])],
    })), "Kolonlar", { pick: true, stack: false }));
    if (focus) [...$("kolonlar").querySelectorAll("button")].find((b) => b.textContent === currentCol)?.focus();
  }
  function openColumn(c) {
    currentCol = c.ad;
    side.hidden = false;
    side.replaceChildren(el("h2", { class: "mono", text: c.ad }), empty("Profil hesaplanıyor…"));
    drawColumns(true);
    loadColumn(c, current);
  }
  const LABELS = { satir_sayisi: "Satır", dolu_sayisi: "Dolu", farkli_deger_sayisi: "Farklı değer", min_uzunluk: "En kısa", max_uzunluk: "En uzun", ort_uzunluk: "Ortalama uzunluk", min_deger: "En küçük", max_deger: "En büyük", ortalama: "Ortalama", null_orani: "Boş oranı" };
  const loadColumn = loader(side, async (c, tbl) => {
    const args = { schema: schema(), table: tbl, column: c.ad };
    const r = await tool("profile_column", args);
    const head = [el("div", { class: "row" }, el("h2", { class: "mono", text: c.ad }), c.pii ? closed("Kişisel veri") : null, el("span", { class: "small muted", text: c.tip }))];
    if (failed(r)) return () => side.replaceChildren(...head, el("p", { text: reasonOf(r) }));
    const p = r.profil;
    let dist;
    if (c.pii) dist = el("p", { class: "slab", text: "Kişisel veri kolonu. Değer dağılımı verilmez." });
    else if (p.farkli_deger_sayisi > me.en_cok_farkli_deger) dist = el("p", { text: `Farklı değer sayısı ${nf.format(me.en_cok_farkli_deger)} sınırını aşıyor. Dağılım verilmez.` });
    else if (!p.farkli_deger_sayisi) dist = el("p", { text: "Kolonda değer yok." });
    else {
      const d = await tool("value_distribution", args);
      dist = failed(d) ? el("p", { text: reasonOf(d) }) : bars(d);
    }
    return () => {
      if (typeof p.null_orani === "number") nulls = { ...nulls, [c.ad]: p.null_orani };
      if (current === tbl) drawColumns(document.activeElement?.closest?.("#kolonlar"));
      side.replaceChildren(...head, facts(Object.entries(p).map(([k, v]) => [LABELS[k] || k, k === "null_orani" && v !== null ? pf.format(v) : fmtValue(v)])), el("div", { class: "stack tight split" }, dist));
      if (side.getBoundingClientRect().top > innerHeight * 0.85) side.scrollIntoView({ block: "start" });
    };
  });
  /** k sınırının altında kalan gruplar: varlığı bilinir, değeri kapalıdır. */
  function hiddenRow(rest, top) {
    if (!rest.grup_sayisi) return null;
    const bar = el("span", { class: "bar" });
    bar.style.width = Math.min(100, (100 * rest.satir_sayisi) / top) + "%";
    return el("li", { class: "kapali" }, el("div", { class: "row between" }, closed(nf.format(rest.grup_sayisi) + " grup"), el("strong", { text: nf.format(rest.satir_sayisi) })), bar);
  }
  function bars(d) {
    const top = Math.max(1, ...d.dagilim.map((x) => x.adet)), rest = d.gizlenen_veya_kalan;
    return el("div", { class: "stack tight" }, el("h3", { text: "Değer dağılımı" }), el("ul", { class: "bars" }, d.dagilim.map((x) => {
      const bar = el("span", { class: "bar" });
      bar.style.width = (100 * x.adet) / top + "%";
      return el("li", {}, el("div", { class: "row between" }, el("span", { text: fmtValue(x.deger) }), el("strong", { text: nf.format(x.adet) })), bar);
    }), hiddenRow(rest, top)), el("p", { class: "small muted", text: `${d.k} satırdan az olan gruplar gizlenir.${rest.grup_sayisi ? ` Gösterilmeyen: ${nf.format(rest.grup_sayisi)} grup, ${nf.format(rest.satir_sayisi)} satır.` : ""}` }));
  }

  function setSchemas(names) {
    pick.replaceChildren(...names.map((s) => new Option(s, s)));
    const def = names.find((s) => s.toLowerCase() === String(conn.varsayilan_sema || "").toLowerCase());
    if (def) pick.value = def;
    $("sema-sec").hidden = names.length < 2;
  }
  $("tablo-ara").addEventListener("input", debounce(load, 400));
  pick.addEventListener("change", () => { current = null; detail.hidden = side.hidden = true; load(); });
  const start = async () => {
    current = null;
    detail.hidden = side.hidden = true;
    setSchemas(conn.semalar || (await tool("list_schemas", {}).catch(() => ({}))).semalar || []);
    await load();
  };
  onSwitch.push(start);
  start();
}

// ---------------------------------------------------------------- başlangıç
function useConnection(c) {
  conn = c;
  $("semalar").textContent = c.semalar === null ? "Şema: tümü" : `Şema: ${c.semalar.join(", ") || "yok"}`;
  if (c.ad) history.replaceState(null, "", location.pathname + "?" + new URLSearchParams({ baglanti: c.ad }));     // yenileyince aynı bağlantı
}
function connections() {
  const list = me.baglantilar, pick = document.querySelector("#baglanti-sec select");
  const wanted = new URLSearchParams(location.search).get("baglanti");
  useConnection(list.find((c) => c.ad === wanted) || list[0]);
  $("baglanti").textContent = conn.ad && list.length === 1 ? "Bağlantı: " + conn.ad : "";
  $("baglanti-sec").hidden = list.length < 2;
  pick.replaceChildren(...list.map((c) => new Option(c.ad, c.ad, false, c === conn)));
  pick.addEventListener("change", () => {
    useConnection(list.find((c) => c.ad === pick.value));
    onSwitch.forEach((f) => f());
  });
  addEventListener("popstate", () => useConnection(conn));       // eski geçmiş girdisi başka bağlantının adını taşıyabilir
}
try {
  me = await api("/api/me");
  $("who").textContent = me.kullanici;
} catch (err) { showError(err); }
if (me.baglantilar.length) connections();
goTo = initShell({
  "/": check, "/kesif": explore,
  "/bulgular": (arg) => {
    if (findings) return findings.open(arg);
    findings = findingsPage(document.querySelector('[data-page="/bulgular"]'), {
      select: arg, params: () => (conn.ad ? { connection: conn.ad } : {}),
      actions: (f) => [el("button", { type: "button", class: "btn", text: "Kontrolde aç", onclick: () => {
        goTo("/");
        fillEditor(f.sql, f.sql.includes("?") ? "Bulgu defteri değerleri saklamaz: ? yerine kendi değerlerinizi yazıp çalıştırın." : "Bulgunun sorgusu açıldı.", { record_as: f.ad });
      } })],
    });
    onSwitch.push(() => findings.open());
  },
}, "dwh-guard çalışma alanı", { keep: true });
if (!me.baglantilar.length && me.kullanici) showError(new Error("Tanımlı bağlantınız yok. BT ekibinden erişim isteyin."));
