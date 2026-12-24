// Üç arayüzün ortak yardımcıları. Sunucudan gelen her metin textContent ile yazılır; innerHTML kullanılmaz.
const SVGNS = "http://www.w3.org/2000/svg";
export const nf = new Intl.NumberFormat("tr-TR", { maximumFractionDigits: 4 });
export const pf = new Intl.NumberFormat("tr-TR", { style: "percent", maximumFractionDigits: 1 });
export const $ = (id) => document.getElementById(id);

export function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  n.append(...kids.flat().filter((k) => k !== null && k !== undefined));
  return n;
}
function svg(tag, attrs, text) {
  const n = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
  if (text !== undefined) n.textContent = text;
  return n;
}

// ---------------- biçim
export function fmtTime(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "?";
  const time = { hour: "2-digit", minute: "2-digit", second: "2-digit" };
  return d.toDateString() === new Date().toDateString()
    ? d.toLocaleTimeString("tr-TR", time)
    : d.toLocaleString("tr-TR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}
export function fmtDateTime(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "?" : d.toLocaleString("tr-TR",
    { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
}
export const fmtValue = (v) => (v === null ? "boş" : typeof v === "number" ? nf.format(v) : v === true ? "evet" : v === false ? "hayır" : String(v));
export const pill = (kind, text) => el("span", { class: "pill " + kind, text });
/** Kapalı değer ya da kolon: siyah blok içinde sözcük. */
export const closed = (text) => el("span", { class: "closed", text });
const SQL_WORD = /\?|\b(?:SELECT|FROM|WHERE|WITH|AS|ON|AND|OR|NOT|NULL|IS|IN|LIKE|BETWEEN|EXISTS|CASE|WHEN|THEN|ELSE|END|DISTINCT|UNION|ALL|(?:LEFT|RIGHT|INNER|FULL|CROSS)(?: OUTER)? JOIN|JOIN|(?:GROUP|ORDER|PARTITION) BY|HAVING|OVER|LIMIT|FETCH)\b/gi;
/** SQL metni; anahtar sözcükler koyu. masked: sunucunun ? ile değiştirdiği değerler karartılır (metin ? kalır). */
export function sqlBox(text, masked = false) {
  const box = el("pre", { tabindex: "0" });
  let at = 0;
  for (const m of text.matchAll(SQL_WORD)) {
    if (m[0] === "?" && !masked) continue;
    box.append(text.slice(at, m.index), m[0] === "?" ? el("span", { class: "gizli", title: "Gizlenen değer", text: "?" }) : el("b", { text: m[0] }));
    at = m.index + m[0].length;
  }
  box.append(text.slice(at));
  return box;
}
/** Sayının üçüncü kişi iyelik eki: 51’i, 2’si, 40’ı, 100’ü. */
export function possessive(n) {
  const ones = ["", "i", "si", "ü", "ü", "i", "sı", "si", "i", "u"], tens = ["", "u", "si", "u", "ı", "si", "ı", "i", "i", "ı"];
  const end = n % 10 ? ones[n % 10] : n % 100 ? tens[(n % 100) / 10] : n % 1000 ? "ü" : n % 1e6 ? "i" : n ? "u" : "ı";
  return nf.format(n) + "’" + end;
}
export const empty = (text) => el("p", { class: "empty", text });
export const field = (label, control, cls = "") => el("label", { class: "field " + cls }, label, control);

// ---------------- sunucu
export class ApiError extends Error {
  constructor(status, body) {
    super(status === 429 ? "Çok fazla istek; biraz sonra yeniden deneyin."
      : (body && (body.hata || body.neden)) || `Sunucu yanıtı: ${status}`);
    this.status = status;
    this.body = body;
  }
}
export async function api(path, body) {
  const opts = { credentials: "same-origin", cache: "no-store" };
  if (body !== undefined) Object.assign(opts, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  let r;
  try {
    // location.origin kullanıcı:parola içermez; adres çubuğunda kimlik bilgisi olsa da fetch çalışır
    r = await fetch(location.origin + path, opts);
  } catch {
    throw new Error("Sunucuya ulaşılamadı.");
  }
  if (r.status === 401) {
    location.assign("/giris?sonra=" + encodeURIComponent(location.pathname));
    return new Promise(() => {});              // sayfa değişiyor; çağıran devam etmesin
  }
  let data = null;
  try { data = await r.json(); } catch { /* gövdesiz yanıt */ }
  if (!r.ok) throw new ApiError(r.status, data);
  return data;
}
export function showError(err) {
  const box = $("error");
  box.textContent = err ? err.message : "";
  box.hidden = !err;
}
/** Yüklemeyi sarar: hata bandı, soluklaştırma ve yalnızca son isteğin sonucunun yazılması. İlk yükleme bitene kadar görünen
 *  [data-bekler] metni ("… okunuyor…") istek düşerse "okunamadı" olur; ekran sonsuza dek yükleniyor görünmez. */
export function loader(target, fn) {
  let seq = 0;
  return async (...args) => {
    const mine = ++seq;
    target.classList.add("busy");
    try {
      const render = await fn(...args);
      if (mine !== seq) return;
      showError(null);
      if (render) render();
      for (const n of target.querySelectorAll("[data-bekler]")) n.removeAttribute("data-bekler");
    } catch (err) {
      if (mine !== seq) return;
      showError(err);
      for (const n of target.querySelectorAll("[data-bekler]")) n.textContent = n.textContent.replace("okunuyor…", "okunamadı.");
    } finally {
      if (mine === seq) target.classList.remove("busy");
    }
  };
}
export function debounce(fn, ms = 300) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// ---------------- sayfa kabuğu: tek HTML, her yol bir sayfa
/** keep: sayfalar arasında yeniden yüklemeden geçilir (yazılan sorgu kaybolmaz). Döndürdüğü işlev: git(yol, bağımsız değişken) */
export function initShell(pages, appName, { keep = false } = {}) {
  const started = new Set();
  function show(path, arg) {
    for (const a of document.querySelectorAll(".links a")) {
      if (a.getAttribute("href") === path) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
    for (const s of document.querySelectorAll("[data-page]")) s.hidden = s.dataset.page !== path;
    document.title = document.querySelector(`[data-page="${path}"] h1`).textContent + " · " + appName;
    showError(null);
    if (!started.has(path) || pages[path].length) pages[path](arg);      // bağımsız değişken alan sayfa her açılışta yenilenir
    started.add(path);
  }
  const known = () => (pages[location.pathname] ? location.pathname : "/");
  const go = (path, arg) => {
    if (path !== location.pathname) history.pushState(null, "", path + (keep ? location.search : ""));
    show(path, arg);
    scrollTo(0, 0);
  };
  if (keep) {
    document.querySelector(".links").addEventListener("click", (e) => {
      const a = e.target.closest("a");
      if (!a || e.ctrlKey || e.metaKey || e.shiftKey || e.button) return;
      e.preventDefault();
      go(a.getAttribute("href"));
      $("icerik").focus({ preventScroll: true });
    });
    addEventListener("popstate", () => show(known()));
  }
  $("logout").addEventListener("click", async () => {
    await api("/api/logout", {}).catch(() => {});
    location.assign("/giris");
  });
  show(known());
  return go;
}

// ---------------- tablo
/** columns: [{ t: başlık, num, cls }]; rows: hücre dizileri (ilk hücre satır başlığıdır) ya da { cells, selected }.
 *  Dört ve daha çok kolonlu tablo telefonda kayıt kartına dönüşür (stack: false kapatır); roller bu yüzden açıkça yazılır.
 *  pick: ilk hücredeki düğme bütün satırı kaplar. */
export function table(columns, rows, label, { cls = "", pick = false, stack = columns.length > 3 } = {}) {
  const colClass = (c) => [c.num ? "num" : "", c.cls || ""].join(" ").trim() || null;
  const body = rows.map((r) => {
    const cells = r.cells || r;
    return el("tr", { role: "row", class: r.selected ? "selected" : null }, cells.map((c, i) => {
      const td = el(i === 0 ? "th" : "td", { class: colClass(columns[i]), scope: i === 0 ? "row" : null, role: i === 0 ? "rowheader" : "cell", "data-l": columns[i].t });
      td.append(...[c].flat().map((x) => (x instanceof Node ? x : /\S{19}/.test(x) ? el("span", { class: "uzun", text: x }) : String(x ?? "—"))));
      if (td.textContent === "—") td.dataset.bos = "";             // telefonda boş hücre yer kaplamaz
      return td;
    }));
  });
  const t = el("table", { role: "table", class: [cls, stack ? "yigin" : "", pick ? "pick" : ""].join(" ").trim() || null }, el("caption", { class: "sr", text: label }),
    el("thead", { role: "rowgroup" }, el("tr", { role: "row" }, columns.map((c) => el("th", { scope: "col", role: "columnheader", class: colClass(c), text: c.t })))), el("tbody", { role: "rowgroup" }, body));
  return el("div", { class: "scroll", tabindex: "0", role: "region", "aria-label": label }, t);
}
export function fillSelect(select, values) {
  const cur = select.value;
  while (select.options.length > 1) select.remove(1);
  for (const v of values) select.add(new Option(v, v));
  if (cur && !values.includes(cur)) select.add(new Option(cur, cur));
  select.value = cur;
}

// ---------------- zaman aralığı
/** <select> + özel aralık alanları; `params()` API parametrelerini verir. */
export function timeRange(root, onChange) {
  const select = root.querySelector("select");
  const custom = root.querySelectorAll(".custom");
  const sync = () => custom.forEach((c) => { c.hidden = select.value !== "custom"; });
  select.addEventListener("change", () => { sync(); if (select.value !== "custom") onChange(); });
  root.querySelectorAll("input").forEach((i) => i.addEventListener("change", onChange));
  sync();
  return {
    select, sync,
    params() {
      const p = new URLSearchParams();
      if (select.value === "today") {
        p.set("range", "all");
        p.set("since", new Date(new Date().setHours(0, 0, 0, 0)).toISOString());
      } else if (select.value === "custom") {
        p.set("range", "all");
        for (const i of root.querySelectorAll("input")) if (i.value) p.set(i.name, new Date(i.value).toISOString());
      } else p.set("range", select.value);
      return p;
    },
  };
}

// ---------------- grafikler
const tip = el("div", { class: "tooltip", role: "status", hidden: true });
document.body.append(tip);
function hover(node, lines) {
  node.addEventListener("pointermove", (e) => {
    tip.replaceChildren(...lines.map((l, i) => el(i ? "div" : "strong", { text: l })));
    tip.hidden = false;
    tip.style.left = Math.min(e.clientX + 14, innerWidth - tip.offsetWidth - 8) + "px";
    tip.style.top = Math.min(e.clientY + 14, innerHeight - tip.offsetHeight - 8) + "px";
  });
  node.addEventListener("pointerleave", () => { tip.hidden = true; });
}
/** Yan yana parçalar: parts: [{ key, n, lines }]; max: tam genişliğin karşılığı; tail: uçtaki metin; room: aralar ve metin için ayrılan yer (satırlar arasında aynı olmalı ki boylar karşılaştırılsın). */
export function segments(parts, max, tail, room = 16) {
  const shown = parts.filter((p) => p.n > 0);
  return el("div", { class: "seg" }, shown.map((p) => {
    const i = el("i", { class: p.key });
    i.style.width = `calc((100% - ${room}px) * ${p.n / Math.max(max, 1)})`;
    if (p.lines) hover(i, p.lines);
    return i;
  }), tail === undefined ? null : el("b", { text: tail }));
}
const HOUR = 3600, DAY = 86400;
const ROWS = [[600, "On dakikalık çağrılar"], [1800, "Yarım saatlik çağrılar"], [HOUR, "Saatlik çağrılar"], [3 * HOUR, "Üç saatlik çağrılar"], [6 * HOUR, "Altı saatlik çağrılar"],
  [DAY, "Günlük çağrılar"], [7 * DAY, "Haftalık çağrılar"], [28 * DAY, "Dört haftalık çağrılar"], [91 * DAY, "Üç aylık çağrılar"], [364 * DAY, "Yıllık çağrılar"]];
/** Zaman satırları: her satır bir gün (ya da saat dilimi, hafta), her parça sunucunun verdiği bir zaman kovası.
 *  series: [{ t, [key]: sayı }], bucket: saniye. Satır boyunun adını döndürür. */
export function timeRows(target, series, bucket, keys) {
  const at = series.map((p) => Date.parse(p.t) / 1000), span = at[at.length - 1] - at[0] + bucket;
  const [size, title] = ROWS.find(([s]) => s >= bucket && span / s <= 15) || ROWS[ROWS.length - 1];
  const midnight = (s) => { const d = new Date(s * 1000); return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime() / 1000; };
  const start = (s) => (size < DAY ? midnight(s) + Math.floor((s - midnight(s)) / size) * size : size === DAY ? midnight(s) : at[0] + Math.floor((s - at[0]) / size) * size);
  const total = (p) => keys.reduce((a, k) => a + p[k.key], 0), rows = new Map();
  series.forEach((p, i) => { const k = start(at[i]); if (!rows.has(k)) rows.set(k, []); rows.get(k).push(p); });
  const list = [...rows], max = Math.max(1, ...list.map(([, ps]) => ps.reduce((a, p) => a + total(p), 0)));
  const room = 60 + 2 * Math.max(...list.map(([, ps]) => ps.reduce((a, p) => a + keys.filter((q) => p[q.key]).length, 0)));
  const name = (s) => new Date(s * 1000).toLocaleString("tr-TR", size < DAY ? { hour: "2-digit", minute: "2-digit" } : size === DAY ? { weekday: "short", day: "numeric" } : size < 364 * DAY ? { day: "numeric", month: "short" } : { month: "short", year: "numeric" });
  target.replaceChildren(el("div", { class: "lines" + (list.length > 9 ? " sik" : "") }, list.map(([k, ps]) => {
    const sum = ps.reduce((a, p) => a + total(p), 0);
    return el("div", {}, el("span", { text: name(k) }), sum
      ? segments(ps.flatMap((p) => keys.map((q) => ({ key: q.key, n: p[q.key], lines: [fmtDateTime(p.t), ...keys.map((x) => `${x.label}: ${nf.format(p[x.key])}`)] }))), max, nf.format(sum), room)
      : el("span", { class: "muted", text: "çağrı yok" }));
  })));
  return title;
}
/** Ölçüm geçmişi. points: [{ v, t, note }] eskiden yeniye. Hedef sayfada olmalı: genişliği oradan okunur. */
export function lineChart(target, points, label) {
  const W = Math.min(640, Math.max(260, target.clientWidth || 420)), H = 172, L = 14, R = 24, T = 34, B = 34;
  const vs = points.map((p) => p.v), lo = Math.min(0, ...vs), hi = Math.max(...vs, lo + 1e-9), last = points.length - 1;
  const x = (i) => (last ? L + (i * (W - L - R)) / last : L), y = (v) => T + (H - T - B) * (1 - (v - lo) / (hi - lo));
  const box = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": label });
  box.append(svg("line", { class: "gridline", x1: 0, x2: W, y1: y(lo), y2: y(lo) }));
  if (last) box.append(svg("polyline", { class: "line", points: points.map((p, i) => `${x(i)},${y(p.v)}`).join(" ") }));
  points.forEach((p, i) => {
    box.append(svg("rect", { class: "dot", x: x(i) - 6, y: y(p.v) - 6, width: 12, height: 12 }));
    if (points.length <= 6 || i === 0 || i === last) box.append(svg("text", { class: "value", x: i ? x(i) : 0, y: y(p.v) - 14, "text-anchor": i ? (i === last ? "end" : "middle") : "start", ...(i === last && i ? { dx: 10 } : {}) }, nf.format(p.v)));
    const hit = svg("rect", { class: "hit", x: x(i) - 16, y: y(p.v) - 16, width: 32, height: 32 });
    hover(hit, [nf.format(p.v), fmtDateTime(p.t), ...(p.note ? [p.note] : [])]);
    box.append(hit);
  });
  const date = (p) => new Date(p.t).toLocaleDateString("tr-TR", { day: "numeric", month: "short", year: "numeric" });
  const put = (px, anchor, text) => box.append(svg("text", { x: px, y: H - 8, "text-anchor": anchor }, text));
  if (last && date(points[0]) !== date(points[last])) put(0, "start", date(points[0]));
  put(last ? W : 0, last ? "end" : "start", (last ? "" : "İlk ölçüm, ") + date(points[last]));
  target.replaceChildren(box);
}
