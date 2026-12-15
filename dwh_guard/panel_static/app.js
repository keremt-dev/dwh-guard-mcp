// dwh-guard izleme paneli. Kayıttan gelen her metin textContent ile yazılır (innerHTML yok):
// denetim kaydındaki SQL/etiketler HTML olarak yorumlanamaz.
"use strict";

const STATUS = [
  { key: "ok", label: "ok" },
  { key: "rejected", label: "reddedildi" },
  { key: "error", label: "hata" },
  { key: "auth", label: "giriş hatası / hız sınırı" },
];
const STATUS_LABEL = { ok: "ok", rejected: "reddedildi", error: "hata" };
const EVENT_LABEL = {
  auth_failed: "MCP: başarısız giriş",
  auth_rate_limited: "MCP: hız sınırı",
  panel_auth_failed: "Panel: başarısız giriş",
  panel_auth_rate_limited: "Panel: hız sınırı",
};
const SIGNAL_LABEL = {
  rejections: "art arda red",
  literal_variants: "aynı kalıp, farklı değerler",
  filtered_checks: "tabloya çok filtreli kontrol",
  k_anonymity_hits: "k-anonimlik sınırı",
};
const ACTION_LABEL = { warn: "uyarı", throttle: "durdurma" };
const SVGNS = "http://www.w3.org/2000/svg";
const nf = new Intl.NumberFormat("tr-TR");
const pf = new Intl.NumberFormat("tr-TR", { style: "percent", maximumFractionDigits: 1 });

const $ = (id) => document.getElementById(id);
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else n.setAttribute(k, v);
  }
  for (const k of kids) if (k !== null && k !== undefined) n.append(k instanceof Node ? k : String(k));
  return n;
}
function svg(tag, attrs) {
  const n = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
  return n;
}
function fmtTime(iso, withDate = true) {
  const d = new Date(iso);
  return withDate
    ? d.toLocaleString("tr-TR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" })
    : d.toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" });
}
function badge(status) {
  return el("span", { class: "badge" }, el("span", { class: "sw " + status }), STATUS_LABEL[status] || status);
}
function empty(text) { return el("p", { class: "empty", text: text || "Bu filtrede kayıt yok." }); }

// ---------------- filtreler
const form = $("filters");
function params() {
  const f = new FormData(form);
  const p = new URLSearchParams();
  const range = f.get("range");
  if (range === "custom") {
    for (const k of ["since", "until"]) {
      const v = f.get(k);
      if (v) p.set(k, new Date(v).toISOString());
    }
    p.set("range", "all");
  } else p.set("range", range);
  for (const k of ["client", "tool", "status"]) if (f.get(k)) p.set(k, f.get(k));
  return p;
}
function fillSelect(name, values) {
  const s = form.elements[name];
  const cur = s.value;
  while (s.options.length > 1) s.remove(1);
  for (const v of values) s.add(new Option(v, v));
  if (cur && !values.includes(cur)) s.add(new Option(cur, cur));
  s.value = cur;
}
form.elements.range.addEventListener("change", () =>
  form.classList.toggle("show-custom", form.elements.range.value === "custom"));
form.addEventListener("submit", (e) => { e.preventDefault(); load(); });
for (const n of ["range", "client", "tool", "status"]) form.elements[n].addEventListener("change", () => {
  if (form.elements.range.value !== "custom") load();
});

// ---------------- tooltip
const tip = $("tooltip");
function showTip(evt, lines) {
  tip.replaceChildren(...lines.map((l) => el("div", { text: l })));
  tip.hidden = false;
  const x = Math.min(evt.clientX + 14, window.innerWidth - tip.offsetWidth - 8);
  const y = Math.min(evt.clientY + 14, window.innerHeight - tip.offsetHeight - 8);
  tip.style.left = x + "px";
  tip.style.top = y + "px";
}
function hideTip() { tip.hidden = true; }

// ---------------- çizimler
function renderTiles(o) {
  const t = (label, value, hint) => el("div", { class: "tile" },
    el("div", { class: "label", text: label }), el("div", { class: "value", text: value }),
    hint ? el("div", { class: "hint", text: hint }) : null);
  $("tiles").replaceChildren(
    t("Araç çağrısı", nf.format(o.cagri), o.danisman + " danışman"),
    t("Reddedilen", nf.format(o.reddedilen), pf.format(o.red_orani) + " red oranı"),
    t("Hata oranı", pf.format(o.hata_orani), nf.format(o.hata) + " hata"),
    t("Maskelenen öğe", nf.format(o.maskelenen_oge), nf.format(o.maskeli_cagri) + " çağrıda"),
    t("Başarısız giriş", nf.format(o.giris_hatasi), "MCP + panel"),
    t("Hız sınırı", nf.format(o.hiz_siniri), "429 yanıtı"),
    t("Süre p95", o.sure_p95_ms == null ? "—" : nf.format(Math.round(o.sure_p95_ms)) + " ms", "araç çağrısı"),
    t("Risk uyarısı", nf.format(o.risk_uyarisi), nf.format(o.durdurulan) + " çağrı durduruldu"),
  );
}

function renderSeries(series, bucket) {
  $("ts-legend").replaceChildren(...STATUS.map((s) => el("span", {}, el("span", { class: "sw " + s.key }), s.label)));
  const W = Math.max(320, $("ts-chart").clientWidth || 1000), H = 220, L = 40, R = 8, T = 10, B = 24;
  const box = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img",
    "aria-label": "Zaman içinde çağrı sayısı, duruma göre yığılmış" });
  const totals = series.map((p) => p.ok + p.rejected + p.error + p.auth);
  const max = Math.max(1, ...totals);
  const step = Math.pow(10, Math.floor(Math.log10(max)));
  const nice = [1, 2, 5, 10].map((m) => m * step).find((v) => max / v <= 5) || step * 10;
  const top = Math.ceil(max / nice) * nice;
  const y = (v) => T + (H - T - B) * (1 - v / top);
  for (let v = 0; v <= top; v += nice) {
    box.append(svg("line", { class: "gridline", x1: L, x2: W - R, y1: y(v), y2: y(v) }));
    const tx = svg("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end" });
    tx.textContent = nf.format(v);
    box.append(tx);
  }
  const n = series.length;
  const slot = (W - L - R) / Math.max(n, 1);
  const bw = Math.max(1, slot - 2);           // 2px boşluk
  const withDate = bucket >= 86400 || n * bucket > 86400;
  const labelEvery = Math.max(1, Math.ceil(n / 8));
  series.forEach((p, i) => {
    const x = L + i * slot + 1;
    let acc = 0;
    const segs = STATUS.filter((s) => p[s.key] > 0);
    segs.forEach((s, j) => {
      const y0 = y(acc), y1 = y(acc + p[s.key]);
      acc += p[s.key];
      const h = Math.max(0, y0 - y1 - (j < segs.length - 1 ? 1 : 0));
      box.append(svg("rect", { class: s.key, x, y: y1, width: bw, height: h, rx: j === segs.length - 1 ? 2 : 0 }));
    });
    const hit = svg("rect", { class: "hit", x: L + i * slot, y: T, width: slot, height: H - T - B });
    hit.addEventListener("mousemove", (e) => showTip(e, [
      fmtTime(p.t, true),
      ...STATUS.map((s) => `${s.label}: ${nf.format(p[s.key])}`),
    ]));
    hit.addEventListener("mouseleave", hideTip);
    box.append(hit);
    if (i % labelEvery === 0) {
      const tx = svg("text", { x: L + i * slot + slot / 2, y: H - 6, "text-anchor": "middle" });
      tx.textContent = withDate ? fmtTime(p.t, true).slice(0, 5) + " " + fmtTime(p.t, false) : fmtTime(p.t, false);
      box.append(tx);
    }
  });
  box.append(svg("line", { class: "axis", x1: L, x2: W - R, y1: y(0), y2: y(0) }));
  $("ts-chart").replaceChildren(box);

  const rows = series.filter((p) => p.ok + p.rejected + p.error + p.auth > 0);
  $("ts-table").replaceChildren(rows.length ? table(
    ["Zaman", ...STATUS.map((s) => s.label)],
    rows.map((p) => [fmtTime(p.t, true), ...STATUS.map((s) => nf.format(p[s.key]))]),
    [false, true, true, true, true]) : empty());
}

function table(head, rows, numeric) {
  const t = el("table");
  t.append(el("thead", {}, el("tr", {}, ...head.map((h, i) => el("th", { class: numeric && numeric[i] ? "num" : null, text: h })))));
  const tb = el("tbody");
  for (const r of rows) {
    tb.append(el("tr", {}, ...r.map((c, i) => {
      const td = el("td", { class: numeric && numeric[i] ? "num" : null });
      if (c instanceof Node) td.append(c); else td.textContent = c;
      return td;
    })));
  }
  t.append(tb);
  return t;
}

function renderBreakdown(target, rows, nameHead) {
  if (!rows.length) return $(target).replaceChildren(empty());
  const max = Math.max(...rows.map((r) => r.toplam));
  const t = table(
    [nameHead, "", "Toplam", "ok", "Red", "Hata", "Maskelenen"],
    rows.map((r) => {
      const bar = el("span", { class: "bar" });
      // CSP style-src 'self' satır içi style özniteliğini engeller; CSSOM ile atama serbest
      bar.style.width = (100 * r.toplam / max).toFixed(1) + "%";
      return [r.ad, bar, nf.format(r.toplam), nf.format(r.ok), nf.format(r.rejected), nf.format(r.error),
        nf.format(r.maskelenen)];
    }),
    [false, false, true, true, true, true, true]);
  t.classList.add("bars");
  $(target).replaceChildren(t);
}

function renderReasons(target, rows, emptyText) {
  $(target).replaceChildren(rows.length
    ? table(["Araç", "Neden", "Adet"], rows.map((r) => [r.arac, el("span", { class: "reason", text: r.neden || "—" }), nf.format(r.adet)]), [false, false, true])
    : empty(emptyText));
}

function renderRisk(summary, alerts) {
  $("risk-summary").replaceChildren(summary.length
    ? table(["Danışman", "Uyarı", ...Object.values(SIGNAL_LABEL), "Durdurulan"],
      summary.map((r) => [r.client, nf.format(r.toplam), ...Object.keys(SIGNAL_LABEL).map((k) => nf.format(r[k] || 0)),
        nf.format(r.durdurulan)]),
      [false, true, true, true, true, true, true])
    : empty("Bu aralıkta risk uyarısı yok."));
  $("risk-alerts").replaceChildren(alerts.length
    ? table(["Zaman", "Danışman", "Sinyal", "Adet / eşik", "Aksiyon", "Tablolar"],
      alerts.slice(0, 50).map((a) => [fmtTime(a.ts), a.client, SIGNAL_LABEL[a.signal] || a.signal,
        `${a.count ?? "?"} / ${a.threshold ?? "?"}`, ACTION_LABEL[a.action] || a.action, (a.tables || []).join(" ")]),
      [false, false, false, true, false, false])
    : empty("Bu aralıkta risk uyarısı yok."));
}

function renderAuth(rows) {
  $("auth").replaceChildren(rows.length
    ? table(["Olay", "IP", "Adet"], rows.map((r) => [EVENT_LABEL[r.olay] || r.olay, r.ip, nf.format(r.adet)]), [false, false, true])
    : empty("Bu aralıkta başarısız giriş ya da hız sınırı olayı yok."));
}

function renderRecent(rows) {
  if (!rows.length) return $("recent").replaceChildren(empty());
  const body = rows.map((e) => {
    if (e.event === "risk_alert") {
      return [fmtTime(e.ts), e.client, el("span", { class: "badge" }, el("span", { class: "sw risk" }), "risk"),
        el("div", {}, el("strong", { text: SIGNAL_LABEL[e.signal] || e.signal }),
          el("div", { class: "args", text: `${e.count ?? "?"} / ${e.threshold ?? "?"} · ${ACTION_LABEL[e.action] || e.action}`
            + ((e.tables || []).length ? " · " + e.tables.join(" ") : "") })), "", ""];
    }
    if (e.event !== "tool_call") {
      return [fmtTime(e.ts), EVENT_LABEL[e.event] || e.event, el("span", { class: "badge" }, el("span", { class: "sw auth" }), "giriş"),
        `${e.remote || "?"} → ${e.path || ""}`, "", ""];
    }
    const detail = el("div");
    const args = Object.entries(e.args || {}).filter(([k, v]) => k !== "sql" && v !== "");
    if (args.length) detail.append(el("div", { class: "args", text: args.map(([k, v]) => `${k}=${v}`).join("  ") }));
    if (e.throttled) detail.append(el("div", { class: "args", text: "risk koruması nedeniyle çalıştırılmadı" }));
    if (e.reason) detail.append(el("div", { class: "reason", text: e.reason }));
    if (e.args && e.args.sql) {
      const d = el("details", {}, el("summary", { text: "SQL (literal'ler gizli)" }), el("pre", { class: "sql", text: e.args.sql }));
      detail.append(d);
    }
    return [fmtTime(e.ts), e.client, badge(e.status), el("div", {}, el("strong", { text: e.tool }), detail),
      nf.format(e.masked_items || 0), e.duration_ms == null ? "—" : nf.format(e.duration_ms)];
  });
  const wrap = el("div", { class: "scroll" });
  wrap.append(table(["Zaman", "Danışman / olay", "Durum", "Araç ve ayrıntı", "Maskelenen", "ms"], body,
    [false, false, false, false, true, true]));
  $("recent").replaceChildren(wrap);
}

function fmtObj(o) {
  return Object.entries(o || {}).map(([k, v]) => `${k}=${v === null ? "∅" : (typeof v === "number" ? nf.format(v) : v)}`).join("  ");
}

function renderFindings(d) {
  if (!d.bulgular.length) return $("findings").replaceChildren(empty("Henüz kaydedilmiş bulgu yok."));
  const rows = d.bulgular.map((f) => {
    const delta = Object.entries(f.degisim || {}).map(([k, v]) =>
      el("span", { class: v > 0 ? "delta up" : (v < 0 ? "delta down" : "delta"), text: `${k} ${v > 0 ? "+" : ""}${nf.format(v)}` }));
    const sql = el("details", {}, el("summary", { text: "SQL" }), el("pre", { class: "sql", text: f.sql }));
    return [fmtTime(f.ts), f.client, el("strong", { text: f.ad }), (f.tablolar || []).join(" "),
      fmtObj(f.sonuc), delta.length ? el("div", {}, ...delta) : "—", sql];
  });
  $("findings").replaceChildren(table(["Zaman", "Danışman", "Bulgu", "Tablolar", "Sonuç", "Değişim", ""], rows));
}

async function loadFindings() {
  try {
    const r = await fetch(location.origin + "/api/findings", { credentials: "same-origin", cache: "no-store" });
    if (r.ok) renderFindings(await r.json());
  } catch (_) { /* bulgu defteri isteğe bağlı */ }
}

// ---------------- yükleme
let timer = null;
async function load() {
  clearTimeout(timer);
  try {
    // location.origin kullanıcı:parola içermez; adres çubuğunda kimlik bilgisi olsa da fetch çalışır
    const r = await fetch(location.origin + "/api/summary?" + params().toString(), { credentials: "same-origin", cache: "no-store" });
    if (!r.ok) throw new Error("Sunucu yanıtı: " + r.status);
    const d = await r.json();
    $("error").hidden = true;
    fillSelect("client", d.secenekler.clientlar);
    fillSelect("tool", d.secenekler.araclar);
    renderTiles(d.ozet);
    renderSeries(d.zaman_serisi, d.aralik.kova_sn);
    renderBreakdown("by-tool", d.araclar, "Araç");
    renderBreakdown("by-client", d.clientlar, "Danışman");
    renderReasons("reasons", d.red_nedenleri, "Bu filtrede reddedilen sorgu yok.");
    renderReasons("errors", d.hata_nedenleri, "Bu filtrede hata yok.");
    renderRisk(d.risk_ozet, d.risk_uyarilari);
    renderAuth(d.giris_olaylari);
    const qs = params().toString();
    // location.origin: adres çubuğunda kullanıcı:parola olsa da bağlantıya kopyalanmasın
    $("export-csv").href = location.origin + "/api/export?format=csv&" + qs;
    $("export-md").href = location.origin + "/api/export?format=md&" + qs;
    renderRecent(d.son_olaylar);
    loadFindings();
    const files = d.kaynak.dosyalar.map((f) => `${f.dosya} (${nf.format(f.olay)})`).join(", ") || "kayıt dosyası yok";
    const meta = [
      el("div", { text: "İzleyen: " + (d.izleyen || "?") }),
      el("div", { text: "Dosyalar: " + files }),
      el("div", { text: "Güncellendi: " + new Date().toLocaleTimeString("tr-TR") }),
    ];
    if (d.kaynak.okunamayan_satir) {
      meta.splice(2, 0, el("div", { text: "Okunamayan satır: " + nf.format(d.kaynak.okunamayan_satir) }));
    }
    $("meta").replaceChildren(...meta);
  } catch (err) {
    $("error").textContent = "Veri alınamadı: " + err.message;
    $("error").hidden = false;
  }
  if (form.elements.auto.checked) timer = setTimeout(load, 30000);
}
form.elements.auto.addEventListener("change", () => { if (form.elements.auto.checked) load(); else clearTimeout(timer); });
load();
