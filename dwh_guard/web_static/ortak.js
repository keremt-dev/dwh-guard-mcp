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
/** Yüklemeyi sarar: hata bandı, soluklaştırma ve yalnızca son isteğin sonucunun yazılması. */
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
    } catch (err) {
      if (mine === seq) showError(err);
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
/** columns: [{ t: başlık, num, cls }]; rows: hücre dizileri (ilk hücre satır başlığıdır) ya da { cells, selected }. */
export function table(columns, rows, label) {
  const cls = (c) => [c.num ? "num" : "", c.cls || ""].join(" ").trim() || null;
  const body = rows.map((r) => {
    const cells = r.cells || r;
    return el("tr", { class: r.selected ? "selected" : null }, cells.map((c, i) => {
      const td = el(i === 0 ? "th" : "td", { class: cls(columns[i]), scope: i === 0 ? "row" : null });
      td.append(...[c].flat().map((x) => (x instanceof Node ? x : String(x ?? "—"))));
      return td;
    }));
  });
  const t = el("table", {}, el("caption", { class: "sr", text: label }),
    el("thead", {}, el("tr", {}, columns.map((c) => el("th", { scope: "col", class: cls(c), text: c.t })))), el("tbody", {}, body));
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
function ticks(max) {
  const step = 10 ** Math.floor(Math.log10(Math.max(max, 1)));
  const nice = [1, 2, 5, 10].map((m) => m * step).find((v) => max / v <= 4) || step * 10;
  const out = [];
  for (let v = 0; v < max + nice; v += nice) out.push(v);
  return out;
}
/** Yığılmış sütun. series: [{ t, [key]: sayı }]; keys: [{ key, label }]; axis(p): x etiketi. */
export function stackedBars(target, series, keys, { axis, label }) {
  const W = Math.max(320, target.clientWidth || 760), H = 230, L = 44, R = 8, T = 12, B = 28;
  const total = (p) => keys.reduce((a, k) => a + p[k.key], 0);
  const ys = ticks(Math.max(1, ...series.map(total)));
  const y = (v) => T + (H - T - B) * (1 - v / ys[ys.length - 1]);
  const box = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": label });
  for (const v of ys) {
    box.append(svg("line", { class: "gridline", x1: L, x2: W - R, y1: y(v), y2: y(v) }),
      svg("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end" }, nf.format(v)));
  }
  const slot = (W - L - R) / series.length, gap = slot > 12 ? Math.min(slot * 0.3, 24) : 1;
  const every = Math.ceil(series.length / Math.max(1, Math.floor((W - L - R) / 76)));
  series.forEach((p, i) => {
    let acc = 0;
    for (const k of keys) {
      if (!p[k.key]) continue;
      const top = y(acc + p[k.key]);
      box.append(svg("rect", { class: k.key, x: L + i * slot + gap / 2, y: top, width: Math.max(1, slot - gap),
        height: Math.max(1, y(acc) - top - 1) }));
      acc += p[k.key];
    }
    if (i % every === 0) box.append(svg("text", { x: L + i * slot + slot / 2, y: H - 8, "text-anchor": "middle" }, axis(p)));
    const hit = svg("rect", { class: "hit", x: L + i * slot, y: T, width: slot, height: H - T - B });
    hover(hit, [fmtDateTime(p.t), ...keys.map((k) => `${k.label}: ${nf.format(p[k.key])}`)]);
    box.append(hit);
  });
  target.replaceChildren(box);
}
/** Ölçüm geçmişi. points: [{ v, t, note }] eskiden yeniye. */
export function lineChart(target, points, label) {
  const W = 420, H = 190, L = 34, R = 34, T = 34, B = 42;
  const vs = points.map((p) => p.v), lo = Math.min(0, ...vs), hi = Math.max(...vs, lo + 1e-9);
  const x = (i) => (points.length === 1 ? W / 2 : L + (i * (W - L - R)) / (points.length - 1));
  const y = (v) => T + (H - T - B) * (1 - (v - lo) / (hi - lo));
  const box = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": label });
  box.append(svg("line", { class: "gridline", x1: 12, x2: W - 12, y1: y(lo), y2: y(lo) }));
  if (points.length > 1) box.append(svg("polyline", { class: "line", points: points.map((p, i) => `${x(i)},${y(p.v)}`).join(" ") }));
  const last = points.length - 1, all = points.length <= 6;
  points.forEach((p, i) => {
    box.append(svg("circle", { class: "dot", cx: x(i), cy: y(p.v), r: 6 }));
    if (all || i === 0 || i === last) box.append(svg("text", { class: "value", x: x(i), y: y(p.v) - 12, "text-anchor": "middle" }, nf.format(p.v)));
    const hit = svg("circle", { cx: x(i), cy: y(p.v), r: 16, fill: "transparent" });
    hover(hit, [nf.format(p.v), fmtDateTime(p.t), ...(p.note ? [p.note] : [])]);
    box.append(hit);
  });
  const date = (p) => new Date(p.t).toLocaleDateString("tr-TR");
  const put = (px, anchor, text, dy) => box.append(svg("text", { x: px, y: H - dy, "text-anchor": anchor }, text));
  const short = (s) => (s.length > 26 ? s.slice(0, 25) + "…" : s);
  if (last === 0) put(W / 2, "middle", "İlk ölçüm, " + date(points[0]), 8);
  else {
    put(12, "start", "İlk ölçüm", 22);
    put(12, "start", date(points[0]), 6);
    put(W - 12, "end", short(points[last].note || "Son ölçüm"), 22);
    put(W - 12, "end", date(points[last]), 6);
  }
  target.replaceChildren(box);
}
