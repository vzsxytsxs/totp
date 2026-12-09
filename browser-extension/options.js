import { loadLang, localize, onLangChange, t } from "./i18n.js";
import { AppError, browserName, explain, forgetPairing, getPairing, ping, request, startPairing } from "./protocol.js";

const SITES = ["https://*/*", "http://*/*"];

const $ = (id) => document.getElementById(id);

function view(section) {
  for (const id of ["connected", "connect", "pairing"]) $(id).classList.toggle("hidden", id !== section);
}

function error(text) {
  $("error").className = "error";
  $("error").textContent = text || "";
}

async function refresh() {
  error("");
  $("test-result").textContent = "";
  const pairing = await getPairing();
  if (pairing) {
    const since = new Date(pairing.since || Date.now()).toLocaleDateString();
    $("connected-text").textContent = t('Connected to Authenticator as "{0}" since {1}.', pairing.name, since);
    view("connected");
  } else {
    if (!$("name").value) $("name").value = browserName();
    view("connect");
  }
}

async function connect(event) {
  event.preventDefault();
  error("");
  const name = $("name").value.trim() || browserName();
  try {
    await ping();
  } catch (e) {
    error(explain(e));
    return;
  }
  try {
    const { code, done } = await startPairing(name);
    $("code").textContent = code;
    view("pairing");
    await done;
    await refresh();
    $("test-result").textContent = t("Connected. You can now fill in logins on websites.");
    $("test-result").className = "ok";
  } catch (e) {
    await refresh();
    error(e instanceof AppError && e.code === "denied" ? t("The connection was denied in Authenticator.") : explain(e));
  }
}

async function test() {
  const result = $("test-result");
  result.className = "";
  result.textContent = t("Testing…");
  try {
    await request("status", {}, false);
    result.className = "ok";
    result.textContent = t("Works. Authenticator is unlocked.");
  } catch (e) {
    if (e instanceof AppError && e.code === "locked") {
      result.className = "ok";
      result.textContent = t("Works. Authenticator is locked right now; it asks for the PIN when you fill in a login.");
    } else {
      result.className = "error";
      result.textContent = explain(e);
    }
  }
}

async function forget() {
  await forgetPairing();
  await refresh();
  $("test-result").textContent = "";
  error("");
  $("error").className = "dim";
  $("error").textContent = t("Disconnected. You can also remove this browser in the app (Tools → Browser integration).");
}

// ------------------------------------------------------------------ offer to save

async function refreshOffer() {
  const { offerSave, neverSave } = await chrome.storage.local.get(["offerSave", "neverSave"]);
  $("offer").checked = !!offerSave && (await chrome.permissions.contains({ origins: SITES }));
  const sites = neverSave || [];
  $("never").classList.toggle("hidden", sites.length === 0);
  $("never-text").textContent = t("Never asked on: {0}", sites.join(", "));
}

async function setOffer() {
  const on = $("offer").checked;
  $("offer-error").textContent = "";
  if (on) {
    // The browser shows its own question here; it must follow the click directly.
    const granted = await chrome.permissions.request({ origins: SITES }).catch(() => false);
    if (!granted) {
      $("offer").checked = false;
      $("offer-error").textContent = t("The permission was not given, so this stays off.");
      return;
    }
    await chrome.storage.local.set({ offerSave: true });
  } else {
    await chrome.storage.local.set({ offerSave: false });
    await chrome.permissions.remove({ origins: SITES }).catch(() => {});
  }
  await chrome.runtime.sendMessage({ cmd: "sync-capture" });
  await refreshOffer();
}

$("connect").addEventListener("submit", connect);
$("test").addEventListener("click", test);
$("forget").addEventListener("click", forget);
$("offer").addEventListener("change", setOffer);
$("never-clear").addEventListener("click", async () => {
  await chrome.storage.local.remove("neverSave");
  await refreshOffer();
});
await loadLang();
localize();
onLangChange(() => {
  localize();
  refresh();
  refreshOffer();
});
refresh();
refreshOffer();
