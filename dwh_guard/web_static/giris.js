// Giriş sayfası. Token tarayıcıda saklanmaz; sunucu yalnızca HttpOnly oturum çerezi verir.
const form = document.getElementById("form");
const error = document.getElementById("hata");

function nextPage() {
  // Yalnızca aynı sitedeki düz bir yol: `//host` ya da `/\host` başka siteye götürür
  const p = new URLSearchParams(location.search).get("sonra") || "/";
  return /^\/[a-z0-9-]*$/.test(p) ? p : "/";
}
function fail(text) {
  error.textContent = text;
  error.hidden = false;
  form.elements.token.select();
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const button = form.querySelector("button");
  button.disabled = true;
  error.hidden = true;
  try {
    const r = await fetch("/api/login", {
      method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: form.elements.token.value }),
    });
    if (r.ok) return location.replace(nextPage());
    if (r.status === 429) fail(`Çok fazla yanlış deneme. ${r.headers.get("retry-after") || 60} saniye sonra yeniden deneyin.`);
    else if (r.status === 401) {
      const expired = (await r.json().catch(() => null))?.error === "expired";
      fail(expired ? "Bu token'ın süresi dolmuş. BT ekibinden yeni token isteyin." : "Token tanınmadı. Boşluk kalmadan, tamamını yapıştırın.");
    }
    else fail("Giriş yapılamadı. Sayfayı sunucunun kendi adresiyle açtığınızdan emin olun.");
  } catch {
    fail("Sunucuya ulaşılamadı. Bağlantınızı denetleyip yeniden deneyin.");
  } finally {
    button.disabled = false;
  }
});
