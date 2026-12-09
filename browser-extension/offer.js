// The "Save this login?" card. Put on a page by the extension after a sign-in
// with a login that is not in the Authenticator app yet. It only shows texts
// and sends back which button was clicked: the password is not here.
(() => {
  if (globalThis.__authenticatorOffer) return;
  const ID = "authenticator-extension-offer";
  let timer = null;

  function close() {
    clearTimeout(timer);
    const old = document.getElementById(ID);
    if (old) old.remove();
  }

  function answer(event, value) {
    // A real click, not one made by the page's scripts.
    if (!event.isTrusted) return;
    close();
    try {
      chrome.runtime.sendMessage({ cmd: "offer", answer: value }).catch(() => {});
    } catch {
      // The extension was reloaded.
    }
  }

  function button(label, value, primary) {
    const el = document.createElement("button");
    el.textContent = label;
    el.style.cssText =
      "all:unset;cursor:pointer;padding:6px 12px;border-radius:6px;font:600 13px system-ui,sans-serif;" +
      (primary ? "background:#2563eb;color:#fff;" : "background:#ffffff1f;color:#fff;");
    el.addEventListener("click", (event) => answer(event, value));
    return el;
  }

  /** texts: { title, user, save, later, never } */
  function show(texts) {
    close();
    const host = document.createElement("div");
    host.id = ID;
    host.style.cssText = "all:initial;";
    // Closed: the page cannot reach inside the card.
    const shadow = host.attachShadow({ mode: "closed" });
    const box = document.createElement("div");
    box.style.cssText =
      "position:fixed;bottom:16px;right:16px;z-index:2147483647;width:340px;max-width:calc(100vw - 32px);box-sizing:border-box;" +
      "padding:14px 16px;border-radius:10px;background:#1e293b;color:#fff;font:13px/1.45 system-ui,sans-serif;" +
      "box-shadow:0 8px 30px #0006;border-left:4px solid #2563eb;";
    const brand = document.createElement("div");
    brand.textContent = "Authenticator";
    brand.style.cssText = "font-size:11px;letter-spacing:.06em;text-transform:uppercase;opacity:.7;margin-bottom:4px;";
    const title = document.createElement("div");
    title.textContent = texts.title;
    title.style.cssText = "font-weight:600;font-size:14px;overflow-wrap:anywhere;";
    const user = document.createElement("div");
    user.textContent = texts.user;
    user.style.cssText = "opacity:.8;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;";
    const actions = document.createElement("div");
    actions.style.cssText = "display:flex;flex-wrap:wrap;gap:8px;margin-top:12px;";
    actions.append(button(texts.save, "save", true), button(texts.later, "later", false), button(texts.never, "never", false));
    box.append(brand, title, user, actions);
    shadow.appendChild(box);
    document.documentElement.appendChild(host);
    // Goes away by itself; the offer comes back on the next page for a short while.
    timer = setTimeout(close, 30000);
  }

  Object.defineProperty(globalThis, "__authenticatorOffer", { value: Object.freeze({ show, close }) });
})();
