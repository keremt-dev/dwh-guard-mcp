// Bulgular sayfası: izleme paneli ve danışman çalışma alanı ortak kullanır.
import { api, debounce, el, empty, fmtDateTime, fmtValue, lineChart, loader, nf, sqlBox, table } from "/ortak.js";

const KIND = { iyi: "good", kotu: "bad" };

function delta(c, many) {
  const text = c.fark === 0 ? "değişmedi" : `${nf.format(Math.abs(c.fark))} ${c.fark < 0 ? "azaldı" : "arttı"}`;
  return el("span", { class: "delta " + (KIND[c.yon] || ""), text: (many ? c.alan + ": " : "") + text });
}
export function deltas(f) {
  if (!f.degisim.length) return f.olcum_sayisi > 1 ? "—" : "İlk ölçüm";
  const changed = f.degisim.filter((c) => c.fark !== 0);
  if (!changed.length) return "Değişmedi";
  return changed.map((c) => delta(c, f.degisim.length > 1));
}
export const resultLines = (o) => Object.entries(o).map(([k, v]) => el("div", { text: `${k} = ${fmtValue(v)}` }));

/** root: sayfa bölümü; opts.owner: danışman sütunu; opts.actions(f): ayrıntı altındaki düğmeler; opts.select: açılacak bulgu adı; opts.params(): ek sorgu alanları */
export function findingsPage(root, opts = {}) {
  const q = root.querySelector("[name=q]"), trend = root.querySelector("[name=trend]");
  const list = root.querySelector(".list"), detail = root.querySelector(".detail");
  const keyOf = (f) => [f.baglanti || "", f.ad, f.tablolar.join(" ")].join("\n");
  let rows = [], selected = null;

  function params() {
    const p = new URLSearchParams(opts.params ? opts.params() : {});
    if (q.value.trim()) p.set("q", q.value.trim());
    if (trend.value) p.set("trend", trend.value);
    return p;
  }
  function draw(total) {
    const f = rows.find((r) => keyOf(r) === selected) || rows.find((r) => r.ad === opts.select) || rows[0];
    selected = f ? keyOf(f) : null;
    const cols = [{ t: "Bulgu" }, { t: opts.owner ? "Danışman" : "Tablolar" }, { t: "Son ölçüm", cls: "genis" }, { t: "Değişim" }, { t: "Zaman" }];
    list.replaceChildren(rows.length ? table(cols, rows.map((r) => ({
      selected: keyOf(r) === selected,
      cells: [el("button", { type: "button", class: "linkbtn", text: r.ad, "aria-pressed": String(keyOf(r) === selected), onclick: () => pick(r) }),
        opts.owner ? r.client : r.tablolar.join(", "), resultLines(r.sonuc), deltas(r), fmtDateTime(r.ts)],
    })), "Bulgular", { pick: true }) : empty(total ? "Bu süzgeçte bulgu yok." : "Henüz kaydedilmiş bulgu yok. Kontrol çalıştırırken bulgu adı verilince burada görünür."));
    drawDetail(f);
  }
  function pick(r) {
    selected = keyOf(r);
    draw(1);
    const b = [...list.querySelectorAll("button")].find((x) => x.getAttribute("aria-pressed") === "true");
    if (b) b.focus();
    if (detail.getBoundingClientRect().top > innerHeight * 0.8) detail.scrollIntoView({ block: "start" });
  }
  function drawDetail(f) {
    detail.hidden = !f;
    if (!f) return;
    const numeric = Object.keys(f.sonuc).filter((k) => typeof f.sonuc[k] === "number");
    const chart = el("div", { class: "chart" });
    const show = (k) => {
      const pts = f.gecmis.filter((m) => typeof m.sonuc[k] === "number").map((m) => ({ v: m.sonuc[k], t: m.ts, note: m.amac }));
      lineChart(chart, pts, `${k}: ilk ölçümde ${fmtValue(pts[0].v)}, son ölçümde ${fmtValue(pts[pts.length - 1].v)}`);
    };
    // Yönü bilinen alan (ör. hata sayısı) grafiğin asıl konusudur
    const first = (f.degisim.find((c) => c.yon) || f.degisim[0] || {}).alan || numeric[0];
    const select = el("select", { onchange: (e) => show(e.target.value) }, numeric.map((k) => new Option(k, k, false, k === first)));
    detail.replaceChildren(...[
      el("h2", { text: f.ad }),
      numeric.length > 1 ? el("label", { class: "field" }, "Grafikteki alan", select) : null,
      first ? chart : null,
      el("div", { class: "small muted", text: `${f.baglanti ? `Bağlantı: ${f.baglanti}. ` : ""}Tablolar: ${f.tablolar.join(", ") || "—"}` }),
      f.gecmis.length > 1 ? el("details", {}, el("summary", { text: `Ölçümler (${f.olcum_sayisi})` }),
        table([{ t: "Zaman" }, { t: "Sonuç" }, { t: "Amaç" }], [...f.gecmis].reverse().map((m) => [fmtDateTime(m.ts), resultLines(m.sonuc), m.amac || "—"]), f.ad + " ölçümleri")) : null,
      el("div", {}, el("div", { class: "small muted", text: "SQL (değerler karartıldı)" }), sqlBox(f.sql, true)),
      ...(opts.actions ? opts.actions(f) : []),
    ].filter(Boolean));
    if (first) show(first);
  }
  const load = loader(list, async () => {
    const p = params();
    const d = await api("/api/findings?" + p);
    return () => {
      rows = d.bulgular || [];                // yetkisiz bağlantıda liste yoktur
      root.querySelector("[data-export=csv]").href = "/api/findings/export?format=csv&" + p;
      root.querySelector("[data-export=md]").href = "/api/findings/export?format=md&" + p;
      draw(d.toplam);
    };
  });
  q.addEventListener("input", debounce(load));
  trend.addEventListener("change", load);
  load();
  return { open(name) { if (name) { opts.select = name; selected = null; q.value = ""; trend.value = ""; } return load(); } };
}
