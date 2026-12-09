// Runs on websites only after "Offer to save logins" is turned on in the
// extension's settings (the browser asks for the permission then). When a
// sign-in form is sent, it tells the extension what was typed, so the
// extension can ask the Authenticator app whether that login is saved yet.
// Nothing leaves this PC, and the page cannot see or call this script.
(() => {
  if (globalThis.__authenticatorCapture || window.top !== window) return;
  globalThis.__authenticatorCapture = true;

  const TEXT_TYPES = new Set(["text", "email", "tel", ""]);
  const USER_WORDS = /user|login|e-?mail|account|identifier|\bid\b|signin|logon|usu[aá]rio|conta/i;
  const SEND_WORDS =
    /log ?in|sign ?in|sign ?on|continue|next|submit|enter|entrar|acessar|continuar|avan[cç]ar|pr[oó]ximo|iniciar/i;

  function visible(el) {
    if (el.disabled || el.type === "hidden") return false;
    const rect = el.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) return false;
    const style = getComputedStyle(el);
    return style.visibility !== "hidden" && style.display !== "none" && Number(style.opacity) > 0.05;
  }

  function attributes(el) {
    return [el.name, el.id, el.placeholder, el.getAttribute("aria-label"), el.getAttribute("autocomplete")]
      .filter(Boolean)
      .join(" ");
  }

  /** What is typed in the sign-in form right now. */
  function typed() {
    const inputs = Array.from(document.querySelectorAll("input")).filter(visible);
    const passwords = inputs.filter((el) => el.type === "password" && el.value && el.maxLength !== 1);
    const values = passwords.map((el) => el.value);
    let password = "";
    if (values.length === 1) password = values[0];
    // Sign-up: password and its confirmation.
    else if (values.length === 2 && values[0] === values[1]) password = values[0];
    // Change of password: current, new, new again.
    else if (values.length === 3 && values[1] === values[2]) password = values[1];
    const texts = inputs.filter((el) => TEXT_TYPES.has(el.type) && el.value.trim() && el.maxLength !== 1);
    let field = null;
    if (passwords.length) {
      const first = passwords[0];
      const before = texts.filter((el) => el.compareDocumentPosition(first) & Node.DOCUMENT_POSITION_FOLLOWING);
      const sameForm = before.filter((el) => el.form && el.form === first.form);
      field = (sameForm.length ? sameForm : before).at(-1) || null;
    } else {
      // First page of a two-step sign-in: only the user name.
      field =
        texts.find((el) => /username|email/.test((el.getAttribute("autocomplete") || "").toLowerCase())) ||
        texts.find((el) => el.type === "email") ||
        texts.find((el) => USER_WORDS.test(attributes(el))) ||
        null;
    }
    return { username: field ? field.value.trim().slice(0, 512) : "", password: password.slice(0, 4096) };
  }

  let last = "";
  function report(event) {
    // Only what the user really did, never events made by the page's scripts.
    if (!event.isTrusted) return;
    const data = typed();
    if (!data.password && !data.username) return;
    const key = data.username + "\n" + data.password;
    if (key === last) return;
    last = key;
    try {
      chrome.runtime.sendMessage({ cmd: "typed", username: data.username, password: data.password }).catch(() => {});
    } catch {
      // The extension was reloaded; this page keeps an old copy of the script.
    }
  }

  addEventListener("submit", report, true);
  addEventListener(
    "keydown",
    (event) => {
      if (event.key === "Enter" && event.target instanceof HTMLInputElement) report(event);
    },
    true,
  );
  addEventListener(
    "click",
    (event) => {
      const el = event.target instanceof Element ? event.target.closest("button, input[type=submit], [role=button]") : null;
      if (!el) return;
      const label = [el.textContent, el.value, el.getAttribute("aria-label"), el.id].filter(Boolean).join(" ");
      if (el.type === "submit" || SEND_WORDS.test(label)) report(event);
    },
    true,
  );
})();
