// dwh-guard izleme paneli. Kayıttan gelen her metin textContent ile yazılır (bkz. ortak.js).
import { $, api, debounce, el, empty, fillSelect, fmtDateTime, fmtTime, initShell, loader, nf, pf, pill, possessive, segments, sqlBox, table, timeRange, timeRows } from "/ortak.js";
import { findingsPage } from "/bulgular.js";

const SERIES = [{ key: "ok", label: "Çalıştı" }, { key: "rejected", label: "Reddedildi" }, { key: "error", label: "Hata" }];
const STATUS = { ok: ["good", "Çalıştı"], rejected: ["stop", "Reddedildi"], error: ["bad", "Hata"] };
const AUTH = {
  auth_failed: "Danışman girişi başarısız", auth_rate_limited: "Danışman girişi engellendi (hız sınırı)",
  panel_auth_failed: "Panel girişi başarısız", panel_auth_rate_limited: "Panel girişi engellendi (hız sınırı)",
  panel_origin_rejected: "Başka siteden gelen istek reddedildi", web_origin_rejected: "Başka siteden gelen istek reddedildi",
  web_auth_failed: "Çalışma alanı girişi başarısız", web_auth_rate_limited: "Çalışma alanı girişi engellendi (hız sınırı)",
};
const SOURCE = { ajan: "Ajan", web: "Web" };
const SIGNAL = {
  rejections: "Art arda ret", literal_variants: "Aynı kalıp, farklı değerler",
  filtered_checks: "Aynı tabloya çok sayıda filtreli kontrol", k_anonymity_hits: "Küçük grup sınırı",
};
const ATTENTION = { risk: ["bad", "Risk"], giris: ["stop", "Giriş"], ayar: ["", "Ayar"], kayit: ["warn", "Kayıt"] };

// ---------------------------------------------------------------- genel bakış
function overview() {
  let timer = null;
  const range = timeRange($("ozet-zaman"), () => load());
  const main = document.querySelector('[data-page="/"]');

  function attention(items) {
    $("ilgi").replaceChildren(...(items.length ? items.map((i) => {
      const link = i.baglanti;
      const p = new URLSearchParams();
      if (link) for (const k of ["durum", "danisman"]) if (link[k]) p.set(k, link[k]);
      if (link && link.sayfa === "/olaylar") p.set("zaman", range.select.value === "custom" ? "all" : range.select.value);
      return el("div", { class: "item attention" }, pill(...ATTENTION[i.tur]),
        el("div", {}, el("h3", { text: i.baslik }), el("p", { text: i.aciklama }),
        link ? el("a", { href: link.sayfa + (p.size ? "?" + p : ""), text: link.sayfa === "/koruma" ? "Koruma durumu" : "Olayları gör" }) : null));
    }) : [empty("Bu aralıkta ilgilenmeniz gereken bir şey yok.")]));
  }
  function tiles(o) {
    $("ozet-cumle").textContent = !o.cagri ? "Bu aralıkta çağrı yok"
      : !o.reddedilen ? `${nf.format(o.cagri)} çağrının hiçbiri reddedilmedi` : `${nf.format(o.cagri)} çağrının ${possessive(o.reddedilen)} reddedildi`;
    const t = (label, value) => el("div", {}, el("dt", { text: label }), el("dd", { text: value }));
    $("tiles").replaceChildren(t("danışman", nf.format(o.danisman)), t("ret oranı", pf.format(o.red_orani)), t(`hata (${pf.format(o.hata_orani)})`, nf.format(o.hata)),
      t(`maskelenen öğe (${nf.format(o.maskeli_cagri)} çağrıda)`, nf.format(o.maskelenen_oge)), t("süre p95", o.sure_p95_ms === null ? "—" : nf.format(Math.round(o.sure_p95_ms)) + " ms"));
  }
  function chart(series, bucket) {
    const calls = series.filter((p) => p.ok + p.rejected + p.error);
    $("legend").replaceChildren(...SERIES.map((s) => el("span", {}, el("span", { class: "sw " + s.key }), s.label)));
    if (!calls.length) {
      $("grafik-baslik").textContent = "Çağrılar";
      $("grafik").replaceChildren(empty("Bu aralıkta çağrı yok."));
      $("grafik-tablo").replaceChildren(empty("Kayıt yok."));
      return;
    }
    $("grafik-baslik").textContent = timeRows($("grafik"), series, bucket, SERIES);
    $("grafik-tablo").replaceChildren(table([{ t: "Zaman" }, ...SERIES.map((s) => ({ t: s.label, num: true }))],
      calls.map((p) => [fmtDateTime(p.t), ...SERIES.map((s) => nf.format(p[s.key]))]), "Zaman içinde çağrılar", { stack: false }));
  }
  const parts = (r) => SERIES.map((s) => ({ key: s.key, n: r[s.key], lines: [r.ad, `${s.label}: ${nf.format(r[s.key])}`] }));
  const reasons = (id, rows, none) => $(id).replaceChildren(rows.length
    ? table([{ t: "Neden" }, { t: "Araç" }, { t: "Adet", num: true }], rows.map((r) => [r.neden || "—", r.arac, nf.format(r.adet)]), none) : empty("Kayıt yok."));

  const load = loader(main, async () => {
    clearTimeout(timer);
    const p = range.params();
    try {
      const d = await api("/api/summary?limit=1&" + p);
      return () => {
        attention(d.ilgi);
        tiles(d.ozet);
        chart(d.zaman_serisi, d.aralik.kova_sn);
        $("danismanlar").replaceChildren(d.clientlar.length ? table(
          [{ t: "Danışman", cls: "nowrap" }, { t: "Dağılım", cls: "genis dagilim" }, { t: "Çağrı", num: true }, { t: "Ret", num: true }, { t: "Risk", num: true }, { t: "Son çağrı", num: true }],
          d.clientlar.map((r) => [r.ad, segments(parts(r), d.clientlar[0].toplam), nf.format(r.toplam), nf.format(r.rejected), nf.format(r.risk), fmtTime(r.son)]), "Danışmanlar") : empty("Bu aralıkta çağrı yok."));
        $("araclar").replaceChildren(d.araclar.length ? table(
          [{ t: "Araç" }, { t: "Çağrı", num: true }, { t: "Ret", num: true }, { t: "Hata", num: true }, { t: "Maskelenen", num: true }],
          d.araclar.map((r) => [r.ad, nf.format(r.toplam), nf.format(r.rejected), nf.format(r.error), nf.format(r.maskelenen)]), "Araçlar") : empty("Kayıt yok."));
        const top = d.red_nedenleri.slice(0, 4);
        $("redler-kisa").replaceChildren(...(top.length ? top.map((r) => el("li", {}, el("span", { class: "clamp", text: r.neden || "—" }), el("strong", { text: nf.format(r.adet) }))) : [el("li", { class: "muted", text: "Bu aralıkta ret yok." })]));
        reasons("redler", d.red_nedenleri, "Ret nedenleri");
        reasons("hatalar", d.hata_nedenleri, "Hata nedenleri");
        $("rapor").href = "/api/export?format=md&" + p;
        const files = d.kaynak.dosyalar.map((f) => `${f.dosya} (${nf.format(f.olay)})`).join(", ") || "kayıt dosyası yok";
        $("kaynak").textContent = `Denetim kaydı: ${files}. Güncellendi: ${new Date().toLocaleTimeString("tr-TR")}`;
      };
    } finally {
      if ($("auto").checked) timer = setTimeout(load, 30000);
    }
  });
  $("auto").addEventListener("change", () => ($("auto").checked ? load() : clearTimeout(timer)));
  load();
}

// ---------------------------------------------------------------- olaylar
const target = (e) => (e.args && (e.args.table || e.args.view) ? [e.args.schema, e.args.table || e.args.view, e.args.column].filter(Boolean).join(".") : "");
function describe(e) {
  if (e.event === "risk_alert") {
    return { kind: "bad", status: "Risk", tool: e.tool || "—", reason: `${SIGNAL[e.signal] || "Risk uyarısı"}: ${e.count ?? "?"} / ${e.threshold ?? "?"}` };
  }
  if (e.event !== "tool_call") return { kind: "stop", status: "Giriş", tool: "—", reason: `${AUTH[e.event] || e.event} (${e.remote})${e.expired ? ": token'ın süresi dolmuş" : ""}` };
  const [kind, status] = STATUS[e.status];
  return { kind, status, tool: e.tool, reason: e.reason || (e.args || {}).purpose || target(e) || "—" };
}

function events() {
  const form = $("filtre"), box = $("olaylar"), detail = $("olay-ayrinti");
  const url = new URLSearchParams(location.search);
  let page = 1, asof = null, rows = [], current = 0;
  const range = timeRange($("olay-zaman"), () => reload());

  // Genel bakıştaki bağlantı süzgeci hazır getirir. Arama metni adrese yazılmaz: geçmişte kişisel veri kalabilir.
  if (url.get("durum")) form.elements.status.value = url.get("durum");
  if (url.get("danisman")) fillSelect(form.elements.client, [url.get("danisman")]), form.elements.client.value = url.get("danisman");
  if (url.get("zaman")) range.select.value = url.get("zaman");
  if (!range.select.value) range.select.value = "today";
  range.sync();

  function params() {
    const p = range.params();
    for (const k of ["client", "tool", "status", "source", "connection", "q"]) if (form.elements[k].value.trim()) p.set(k, form.elements[k].value.trim());
    return p;
  }
  function show(i, focus) {
    current = i;
    const e = rows[i];
    box.replaceChildren(rows.length ? table([{ t: "Zaman", cls: "nowrap" }, { t: "Durum" }, { t: "Neden", cls: "genis" }, { t: "Araç" }, { t: "Danışman", cls: "nowrap" }, { t: "Kaynak" }],
      rows.map((r, j) => {
        const d = describe(r);
        return { selected: j === i, cells: [
          el("button", { type: "button", class: "linkbtn", text: fmtTime(r.ts), "aria-pressed": String(j === i), "aria-label": `${fmtTime(r.ts)} olayının ayrıntısı`, onclick: () => show(j, true) }),
          pill(d.kind, d.status), el("span", { class: "clamp", text: d.reason }), el("span", { class: "mono", text: d.tool }), r.source || r.expired ? r.client : "—", SOURCE[r.source] || "—"] };
      }), "Olaylar", { cls: "olaylar", pick: true }) : empty("Bu süzgeçte olay yok."));
    detail.hidden = !e;
    if (!e) return;
    const d = describe(e), args = e.args || {};
    const facts = [["Araç", d.tool], ["Danışman", e.source || e.expired ? e.client : "bilinmiyor"]];
    if (e.source) facts.push(["Kaynak", e.source === "web" ? "Web (çalışma alanı)" : "Yapay zekâ ajanı"]);
    if (e.connection) facts.push(["Bağlantı", e.connection]);
    if (e.event === "risk_alert") facts.push(["Tablolar", (e.tables || []).join(", ") || "—"], ["Pencere", `${nf.format(e.window_s ?? 0)} saniye`], ["Davranış", e.action === "throttle" ? "veri araçları durduruldu" : "yalnızca uyarı"]);
    else if (e.event === "tool_call") {
      facts.push(["Amaç / hedef", args.purpose || target(e) || "—"], ["Süre", e.duration_ms === null ? "—" : nf.format(e.duration_ms) + " ms"], ["Maskelenen öğe", nf.format(e.masked_items)]);
      for (const [k, v] of Object.entries(args)) if (!["sql", "purpose", "table", "view", "schema", "column"].includes(k) && v !== "") facts.push([k, String(v)]);
    } else facts.push(["Adres", e.remote], ["Yol", e.path || "—"]);
    detail.replaceChildren(...[
      el("h2", { text: `${d.status}, ${fmtDateTime(e.ts)}` }), el("p", { text: e.throttled ? "Risk koruması nedeniyle çalıştırılmadı. " + (e.reason || "") : d.reason }),
      el("dl", { class: "facts" }, facts.map(([k, v]) => el("div", {}, el("dt", { text: k }), el("dd", { text: v })))),
      args.sql ? el("div", {}, el("div", { class: "small muted", text: "SQL (değerler karartıldı)" }), sqlBox(args.sql, true)) : null,
      e.event === "risk_alert" ? el("p", { class: "small muted", text: "Risk kaydında sorgu metni tutulmaz." }) : null,
    ].filter(Boolean));
    if (focus) {
      box.querySelectorAll("button")[i].focus();
      if (detail.getBoundingClientRect().top > innerHeight * 0.8) detail.scrollIntoView({ block: "start" });
    }
  }
  const load = loader(box, async () => {
    const p = params();
    $("olay-csv").href = "/api/export?format=csv&" + p;
    if (page > 1 && asof && !p.get("until")) p.set("until", asof);
    p.set("page", page);
    const d = await api("/api/events?" + p);
    return () => {
      if (page === 1) asof = d.an;
      page = d.sayfa;
      rows = d.olaylar;
      fillSelect(form.elements.client, d.secenekler.clientlar);
      fillSelect(form.elements.tool, d.secenekler.araclar);
      fillSelect(form.elements.connection, d.secenekler.baglantilar);
      $("baglanti-sec").hidden = form.elements.connection.options.length < 2;
      const first = (d.sayfa - 1) * d.adet + 1;
      $("olay-sayi").textContent = d.toplam ? `${nf.format(first)}–${nf.format(first + rows.length - 1)} / ${nf.format(d.toplam)} olay` : "0 olay";
      $("onceki").disabled = d.sayfa <= 1;
      $("sonraki").disabled = d.sayfa >= d.sayfa_sayisi;
      show(0);
    };
  });
  function reload() {
    page = 1;
    const p = new URLSearchParams();
    if (form.elements.status.value) p.set("durum", form.elements.status.value);
    if (form.elements.client.value) p.set("danisman", form.elements.client.value);
    p.set("zaman", range.select.value);
    history.replaceState(null, "", "/olaylar?" + p);
    return load();
  }
  form.addEventListener("submit", (e) => { e.preventDefault(); reload(); });
  form.elements.q.addEventListener("input", debounce(reload));
  for (const k of ["client", "tool", "status", "source", "connection"]) form.elements[k].addEventListener("change", reload);
  $("onceki").addEventListener("click", () => { page -= 1; load(); });
  $("sonraki").addEventListener("click", () => { page += 1; load(); });
  load();
}

// ---------------------------------------------------------------- koruma durumu
const PROTECTION = { uygun: ["good", "Uygun"], dikkat: ["warn", "Dikkat"], bilinmiyor: ["", "Bilinmiyor"] };
const scope = (schemas) => (schemas === null ? "izinli şemaların tümü" : schemas.join(", ") || "hiçbiri");
const protection = () => loader(document.querySelector('[data-page="/koruma"]'), async () => {
  const d = await api("/api/protection");
  const open = d.ayarlar.filter((r) => r.durum !== "uygun").length;
  return () => {
    $("ayar-baslik").textContent = !d.ayarlar.length ? "Ayarlar" : open ? `${nf.format(d.ayarlar.length)} ayardan ${possessive(open)} dikkat istiyor` : `${nf.format(d.ayarlar.length)} ayarın hepsi uygun`;
    $("ayarlar").replaceChildren(d.ayarlar.length ? table([{ t: "Ayar" }, { t: "Şu anki değer" }, { t: "Durum" }, { t: "Anlamı", cls: "genis" }],
      d.ayarlar.map((r) => [r.ad, el("span", { class: "mono", text: r.deger }), pill(...PROTECTION[r.durum]), r.anlam]), "Koruma ayarları") : empty(d.hata));
    $("ayar-not").textContent = d.guncelleme ? `Config dosyasının son değişikliği: ${fmtDateTime(d.guncelleme)}. Sunucu dosyayı açılışta okur; sonradan yapılan değişiklik yeniden başlatınca geçerli olur.` : "";
    $("erisimler").replaceChildren(d.erisimler.length ? table([{ t: "Danışman" }, { t: "Erişim" }, { t: "Bitiş" }, { t: "Son çağrı" }],
      d.erisimler.map((r) => [r.danisman, r.baglantilar ? r.baglantilar.map((b) => el("div", { text: `${b.ad}: ${scope(b.semalar)}` })) : scope(r.semalar),
        !r.bitis ? "süresiz" : r.doldu ? [pill("warn", "Doldu"), " " + r.bitis] : r.bitis, r.son ? fmtDateTime(r.son) : "çağrı yok"]), "Danışman erişimleri") : empty("Tanımlı danışman yok."));
  };
})();

api("/api/me").then((d) => { $("who").textContent = d.kullanici; }).catch(() => {});
initShell({ "/": overview, "/olaylar": events, "/bulgular": () => findingsPage(document.querySelector('[data-page="/bulgular"]'), { owner: true }), "/koruma": protection }, "dwh-guard izleme paneli");
