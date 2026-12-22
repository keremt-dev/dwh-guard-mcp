// Yönetim uygulaması: bağlantı listesi, dört adımlı ekleme, danışman erişimleri. Parola ve token özeti hiçbir yanıtta yoktur.
import { $, api, el, empty, fmtDateTime, initShell, loader, nf, pill, showError, table } from "/ortak.js";

const STATE = { uygun: ["good", "Uygun"], dikkat: ["warn", "Dikkat"], belirsiz: ["warn", "Belirlenemedi"], engel: ["bad", "Engel"], baglanamadi: ["bad", "Bağlanamadı"] };
const state = (s) => pill(...(STATE[s] || ["", "Denetlenmedi"]));
const day = (iso) => iso.split("-").reverse().join(".");
const names = (list) => (list === null ? "izinli şemaların tümü" : list.join(", ") || "hiçbiri");
let me = { turler: [] };

function info(text) {
  $("bilgi").textContent = text;
  $("bilgi").hidden = !text;
}
/** Geri alınamayan işlem: ilk tıklama sorar, ikinci tıklama yapar. */
function confirmButton(label, question, run, name) {
  const box = el("span", { class: "row" });
  const first = el("button", { type: "button", class: "btn danger", text: label, "aria-label": `${label}: ${name}`, onclick: () => {
    const yes = el("button", { type: "button", class: "btn danger", text: question, onclick: async () => {
      yes.disabled = true;
      try { await run(); } catch (err) { showError(err); box.replaceChildren(first); first.focus(); }
    } });
    box.replaceChildren(yes, el("button", { type: "button", class: "btn", text: "Vazgeç", onclick: () => { box.replaceChildren(first); first.focus(); } }));
    yes.focus();
  } });
  box.append(first);
  return box;
}
/** Alan hatasını hem üstte hem alanın kendisinde gösterir. */
function fieldError(form, err, alias = {}) {
  showError(err);
  const name = err.body && err.body.alan;
  const input = name && form.elements[alias[name] || name];
  if (input && input.focus) {
    input.setAttribute("aria-invalid", "true");
    input.addEventListener("input", () => input.removeAttribute("aria-invalid"), { once: true });
    input.focus();
  }
}

// ---------------------------------------------------------------- bağlantı listesi
function list() {
  const box = $("baglantilar"), all = $("tumunu-denetle");
  const saved = new URLSearchParams(location.search).get("kaydedildi");
  if (saved) {
    info(`${saved} kaydedildi. MCP sunucusu değişikliği yeniden başlatmadan alır.`);
    history.replaceState(null, "", "/");
  }
  function draw(d) {
    const cols = [{ t: "Bağlantı" }, { t: "Veritabanı" }, { t: "Şemalar" }, { t: "Güvenlik denetimi" }, { t: "Danışman", num: true }, { t: "Son denetim" }];
    box.replaceChildren(d.baglantilar.length ? table(cols, d.baglantilar.map((c) => [
      c.duzenlenebilir ? el("a", { href: "/yeni?duzenle=" + encodeURIComponent(c.ad), text: c.ad }) : [c.ad, el("div", { class: "small muted", text: "config.yaml" })],
      [c.veritabani, el("div", { class: "small muted", text: c.sunucu })], c.semalar === null ? "sınırsız" : c.semalar.join(", "),
      [state(c.denetim && c.denetim.durum), c.denetim && c.denetim.neden ? el("div", { class: "small", text: c.denetim.neden }) : ""],
      nf.format(c.danisman),
      el("div", {}, el("div", { text: c.denetim ? fmtDateTime(c.denetim.ts) : "—" }),
        el("button", { type: "button", class: "linkbtn", text: "Denetle", "aria-label": "Denetle: " + c.ad, onclick: (e) => check([c.ad], e.target) })),
    ]), "Bağlantılar") : empty("Henüz bağlantı yok. “Yeni bağlantı” ile ekleyin."));
    $("degisiklikler").replaceChildren(d.degisiklikler.length ? table([{ t: "Zaman" }, { t: "Kim" }, { t: "Ne değişti" }],
      d.degisiklikler.map((r) => [fmtDateTime(r.ts), r.kim, r.metin]), "Son değişiklikler") : empty("Henüz değişiklik yok."));
    all.disabled = !d.baglantilar.length;
    all.onclick = () => check(d.baglantilar.map((c) => c.ad), all);
  }
  async function check(which, button) {
    button.disabled = true;
    for (const [i, name] of which.entries()) {
      info(`Denetleniyor: ${name} (${i + 1}/${which.length})`);
      try { draw(await api(`/api/baglantilar/${encodeURIComponent(name)}/denetle`, {})); showError(null); } catch (err) { showError(err); }
    }
    info("Denetim bitti.");
    button.disabled = false;
  }
  loader(box, async () => {
    const d = await api("/api/baglantilar");
    return () => draw(d);
  })();
}

// ---------------------------------------------------------------- dört adımlı bağlantı formu
async function wizard() {
  document.querySelector('.links a[href="/"]').setAttribute("aria-current", "true");
  const forms = [...document.querySelectorAll("[data-adim]")], [conn, schema, pii, audit] = forms;
  const titles = ["Bağlantı", "Şemalar", "Kişisel veri", "Denetim"], next = $("devam"), back = $("geri");
  const editing = new URLSearchParams(location.search).get("duzenle");
  let step = 0, reached = 0, verdict = null, rows = [];
  let record = true, decided = null;          // record: kayıt adı bağlantı adını izlesin; decided: kolonlarına karar verilen şemalar
  let old = { schemas: [], default_schema: "", timeout_s: 30, pii_columns: [] };
  const f = conn.elements, kinds = Object.fromEntries(me.turler.map((t) => [t.kod, t]));
  f.type.replaceChildren(...me.turler.map((t) => new Option(t.ad, t.kod)));

  $("adimlar").replaceChildren(...titles.map((t, i) => el("li", {}, el("button", { type: "button", class: "btn", text: `${i + 1}. ${t}`, onclick: () => go(i) }))));
  function sync() {
    const kind = f.type.value, slug = f.name.value.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
    for (const n of conn.querySelectorAll(".sunucu")) n.hidden = kind === "sqlite";
    $("veritabani-adi").textContent = { oracle: "Servis adı", trino: "Katalog", sqlite: "Dosya adı" }[kind] || "Veritabanı";
    const env = f.source.value === "env";
    if (record) f.record.value = slug ? (env ? "DWH_DB_PASSWORD_" + slug.toUpperCase().replace(/-/g, "_") : "dwh-guard-" + slug) : "";
    $("kayit-adi").textContent = env ? "Ortam değişkeninin adı" : "Kasadaki kayıt adı";
    $("parola-aciklama").textContent = env ? "Bu değişkeni hem MCP sunucusunun hem yönetim uygulamasının ortamında tanımlayıp ikisini yeniden başlatın."
      : "Sunucuda, MCP sunucusunu çalıştıran kullanıcıyla bir kez şu komutu çalıştırın; parolayı orada sorar.";
    $("parola-komut").textContent = env ? f.record.value : `python -m keyring set ${f.record.value || "<kayıt adı>"} ${f.username.value.trim() || "<kullanıcı>"}`;
  }
  f.record.addEventListener("input", () => { record = false; });
  f.source.addEventListener("change", () => { record = true; sync(); });
  f.type.addEventListener("change", () => { f.port.value = kinds[f.type.value].port || ""; });
  conn.addEventListener("input", sync);
  // Önceki adım değişince sonrakiler yeniden geçilir: yeni şemanın kolonlarına bakılmadan denetime atlanamaz
  for (const x of [conn, schema]) x.addEventListener("input", () => { reached = step; verdict = null; buttons(); });

  const checked = (root) => [...root.querySelectorAll("input:checked")].map((i) => i.value);
  function data() {
    const out = { name: f.name.value.trim(), type: f.type.value, database: f.database.value.trim() };
    if (out.type !== "sqlite") Object.assign(out, { host: f.host.value.trim(), port: Number(f.port.value), username: f.username.value.trim(),
      password: { source: f.source.value, name: f.record.value.trim() } });
    const schemas = checked($("semalar")), inSchemas = (c) => schemas.some((s) => c.startsWith(s.toLowerCase() + "."));
    return Object.assign(out, { schemas, default_schema: schema.elements.default_schema.value,
      timeout_s: Number(schema.elements.timeout_s.value), pii_columns: (decided ? checked($("supheli")) : old.pii_columns).filter(inSchemas) });
  }
  const send = (path, extra) => api(path, { baglanti: data(), duzenle: Boolean(editing), ...extra });

  const enter = [
    async () => {},
    async () => {
      const picked = checked($("semalar")).length ? checked($("semalar")) : old.schemas;
      const d = await send("/api/taslak/semalar");
      const options = () => {
        const cur = schema.elements.default_schema.value || old.default_schema, on = checked($("semalar"));
        schema.elements.default_schema.replaceChildren(...on.map((s) => new Option(s, s, false, s.toLowerCase() === cur.toLowerCase())));
      };
      $("semalar").replaceChildren($("semalar").firstElementChild, ...d.semalar.map((s) => el("label", { class: "check line" },
        el("input", { type: "checkbox", value: s.ad, checked: picked.includes(s.ad.toLowerCase()) || picked.includes(s.ad), onchange: options }),
        el("strong", { text: s.ad }), el("span", { text: `${nf.format(s.tablo)} tablo` }))));
      if (!d.semalar.length) $("semalar").append(empty("Bu kullanıcının görebildiği şema yok."));
      options();
    },
    async () => {
      const d = await send("/api/taslak/kisisel", { karar: decided || old.schemas });
      $("kisisel-ozet").textContent = `Kolon adına göre ${nf.format(d.isaretli)} kolon kişisel veri olarak işaretlendi.` +
        (d.supheli.length ? " Aşağıdakiler kurallara uymuyor ama şüpheli; siz karar verin." : " Başka şüpheli kolon bulunmadı.");
      const risk = { yuksek: "yüksek", orta: "orta", dusuk: "düşük" };
      extras([...d.supheli.map((s) => ({ ...s, neden: `${s.neden} (${risk[s.risk]})` })), ...d.ek.map((k) => ({ kolon: k, neden: "Elle eklendi", sec: true }))]);
      decided = checked($("semalar")).map((s) => s.toLowerCase());
    },
    async () => {
      $("maddeler").replaceChildren(el("p", { class: "muted", text: "Denetleniyor…" }));
      try { drawVerdict(await send("/api/taslak/denetim")); } catch (err) { $("maddeler").replaceChildren(); verdict = null; throw err; }
    },
  ];
  function extras(list) {
    rows = list;
    $("supheli").replaceChildren(rows.length ? table([{ t: "Kolon" }, { t: "Neden şüpheli" }, { t: "Kişisel veri say" }], rows.map((s) => [
      el("span", { class: "mono", text: s.kolon }), s.neden,
      el("label", { class: "check" }, el("input", { type: "checkbox", value: s.kolon, checked: s.sec, "aria-label": "Koru: " + s.kolon,
        onchange: (e) => { s.sec = e.target.checked; } }), "Koru")]), "Şüpheli kolonlar") : "");
  }
  $("kolon-ekle").addEventListener("click", () => {
    const input = pii.elements.extra, name = input.value.trim().toLowerCase();
    if (name.split(".").length < 3) return showError(new Error("Kolonu şema.tablo.kolon biçiminde yazın."));
    showError(null);
    if (!rows.some((r) => r.kolon === name)) extras([...rows, { kolon: name, neden: "Elle eklendi", sec: true }]);
    input.value = "";
    input.focus();
  });

  function drawVerdict(d) {
    verdict = d.durum;
    $("maddeler").replaceChildren(...d.maddeler.map((m) => el("div", { class: "row item" }, state(m.durum),
      el("div", { class: "grow" }, el("strong", { text: m.ad }), el("p", { class: "muted", text: m.ayrinti })))),
      ...(d.durum === "engel" ? [el("p", { class: "notice", text: "Yazma yetkisi olan kullanıcıyla bağlantı kaydedilmez. Yetkiyi kaldırıp yeniden denetleyin." })] : []));
    if (d.komutlar) $("komutlar").textContent = d.komutlar;
    buttons();
  }
  function buttons() {
    back.hidden = step === 0;
    next.textContent = step < 3 ? "Devam" : verdict && verdict !== "uygun" ? "Uyarıyla kaydet" : "Kaydet";
    next.hidden = step === 3 && (verdict === "engel" || verdict === null);
    [...$("adimlar").querySelectorAll("button")].forEach((b, i) => {
      b.disabled = i > reached;
      if (i === step) b.setAttribute("aria-current", "step"); else b.removeAttribute("aria-current");
    });
  }
  async function busy(fn) {
    for (const b of [next, back, $("yeniden")]) b.disabled = true;
    document.querySelector('[data-page="/yeni"]').classList.add("busy");
    try { await fn(); showError(null); return true; } catch (err) {
      fieldError(forms[["schemas", "default_schema", "timeout_s"].includes(err.body && err.body.alan) ? 1 : (err.body && err.body.alan) === "pii_columns" ? 2 : 0], err,
        { password: "record", pii_columns: "extra" });
      return false;
    } finally {
      for (const b of [next, back, $("yeniden")]) b.disabled = false;
      document.querySelector('[data-page="/yeni"]').classList.remove("busy");
    }
  }
  function show(i) {
    step = i;
    reached = Math.max(reached, i);
    forms.forEach((x, n) => { x.hidden = n !== i; });
    buttons();
    forms[i].querySelector("h2").focus({ preventScroll: true });
  }
  async function go(i) {
    if (i === step) return;
    if (i > step) {
      if (i === 3) { verdict = null; show(3); await busy(enter[3]); return buttons(); }       // hata olsa da denetim adımında kalınır
      if (!(await busy(enter[i]))) return;
    }
    showError(null);
    show(i);
  }
  async function save() {
    await busy(async () => {
      try {
        const d = await api("/api/baglantilar", { baglanti: data(), duzenle: Boolean(editing), uyariyla: verdict !== null && verdict !== "uygun" });
        location.assign("/?kaydedildi=" + encodeURIComponent(d.ad));
      } catch (err) {
        if (err.body && err.body.maddeler) drawVerdict(err.body);
        throw err;
      }
    });
  }
  next.addEventListener("click", () => (step < 3 ? go(step + 1) : save()));
  back.addEventListener("click", () => go(step - 1));
  $("yeniden").addEventListener("click", async () => { await busy(enter[3]); buttons(); });
  $("komut-goster").addEventListener("click", (e) => {
    const open = ($("komutlar").hidden = !$("komutlar").hidden) === false;
    e.target.setAttribute("aria-expanded", String(open));
    e.target.textContent = open ? "Yetki komutlarını gizle" : "Yetki komutlarını göster";
  });
  // Düğmeler formların dışında: Enter'ı tarayıcı kendiliğinden "Devam" saymaz
  forms.forEach((x) => {
    x.addEventListener("submit", (e) => e.preventDefault());
    x.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" || e.target.tagName !== "INPUT" || e.target.type === "checkbox") return;
      e.preventDefault();
      if (e.target.name === "extra") $("kolon-ekle").click(); else if (step < 3 && !next.disabled) go(step + 1);
    });
  });

  f.port.value = kinds[f.type.value].port || "";
  if (editing) {
    $("baslik").textContent = "Bağlantıyı düzenle: " + editing;
    try {
      const d = await api("/api/baglantilar/" + encodeURIComponent(editing));
      old = d;
      for (const k of ["name", "type", "host", "port", "database", "username"]) if (d[k] !== undefined) f[k].value = d[k];
      if (d.password) { f.source.value = d.password.source; f.record.value = d.password.name; record = false; }
      f.name.readOnly = true;
      schema.elements.timeout_s.value = d.timeout_s;
      document.querySelector('[data-page="/yeni"] .head').append(confirmButton("Bağlantıyı kaldır", "Kaldır ve yetkileri sil", async () => {
        await api(`/api/baglantilar/${encodeURIComponent(editing)}/kaldir`, {});
        location.assign("/");
      }, editing));
    } catch (err) { showError(err); next.disabled = true; }
  }
  sync();
  buttons();
}

// ---------------------------------------------------------------- danışman erişimleri
function accesses() {
  const box = $("erisimler"), form = $("yeni-erisim"), grants = $("yetkiler").querySelector("div");
  const iso = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  const now = new Date();
  form.elements.bitis.min = iso(now);
  form.elements.bitis.value = iso(new Date(now.getFullYear(), now.getMonth() + 3, now.getDate()));

  function draw(d) {
    const cols = [{ t: "Danışman" }, { t: "Bağlantı ve şemalar" }, { t: "Bitiş" }, { t: "Son kullanım" }, { t: "İşlem" }];
    box.replaceChildren(d.erisimler.length ? table(cols, d.erisimler.map((a) => [a.danisman,
      a.baglantilar.length ? a.baglantilar.map((b) => el("div", { text: `${b.ad}: ${names(b.semalar)}` })) : "bağlantısı kalmadı",
      !a.bitis ? "süresiz" : a.doldu ? [pill("warn", "Doldu"), " " + day(a.bitis)] : day(a.bitis), a.son ? fmtDateTime(a.son) : "—",
      a.iptal_edilebilir ? confirmButton("İptal et", "Evet, iptal et", async () => {
        await api("/api/erisimler/iptal", { danisman: a.danisman });
        $("token").textContent = "";
        $("yeni-token").hidden = true;
        info(`${a.danisman} erişimi iptal edildi. Açık oturumu bir sonraki istekte kapanır.`);
        await load();
        $("icerik").focus();
      }, a.danisman) : el("span", { class: "small muted", text: "config.yaml" })]), "Danışman erişimleri") : empty("Henüz erişim yok."));
    grants.replaceChildren(...(d.baglantilar.length ? d.baglantilar.map((c) => {
      const inner = el("div", { class: "row alt", hidden: true, role: "group", "aria-label": c.ad + " şemaları" }, c.semalar.map((s) => el("label", { class: "check" },
        el("input", { type: "checkbox", value: s, checked: true, "data-sema": c.ad }), s)));
      return el("div", {}, el("label", { class: "check" }, el("input", { type: "checkbox", value: c.ad, "data-baglanti": true,
        onchange: (e) => { inner.hidden = !e.target.checked; } }), el("strong", { text: c.ad })), inner);
    }) : [empty("Önce bir bağlantı ekleyin.")]));
  }
  const load = loader(box, async () => {
    const d = await api("/api/erisimler");
    return () => draw(d);
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const button = form.querySelector("[type=submit]"), wanted = {};
    for (const c of form.querySelectorAll("[data-baglanti]:checked")) {
      wanted[c.value] = [...form.querySelectorAll("[data-sema]:checked")].filter((s) => s.dataset.sema === c.value).map((s) => s.value);
    }
    button.disabled = true;
    try {
      const d = await api("/api/erisimler", { danisman: form.elements.danisman.value.trim(), bitis: form.elements.bitis.value, baglantilar: wanted });
      showError(null);
      form.elements.danisman.value = "";
      await load();
      $("token-baslik").textContent = `${d.danisman} için token (son gün ${day(d.bitis)})`;
      $("token").textContent = d.token;
      $("kopyala").textContent = "Kopyala";
      $("yeni-token").hidden = false;
      $("token-baslik").focus();
    } catch (err) { fieldError(form, err, { label: "danisman" }); } finally { button.disabled = false; }
  });
  $("kopyala").addEventListener("click", async (e) => {
    try { await navigator.clipboard.writeText($("token").textContent); e.target.textContent = "Kopyalandı"; } catch { getSelection().selectAllChildren($("token")); }
  });
  $("token-kapat").addEventListener("click", () => { $("token").textContent = ""; $("yeni-token").hidden = true; $("icerik").focus(); });
  load();
}

try {
  me = await api("/api/me");
  $("who").textContent = me.kullanici;
} catch (err) { showError(err); }
initShell({ "/": list, "/yeni": wizard, "/erisimler": accesses }, "dwh-guard yönetim");
