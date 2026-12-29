// Service worker: the Ctrl+Shift+U shortcut, unlocking the app for the popup,
// and offering to save a login that is not in the app yet.
import { loadLang, t } from "./i18n.js";
import { VERSION, resumePasskeys, startPasskeys } from "./passkeys.js";
import { AppError, detectFields, explain, fillLogin, request, showMessage, webPage } from "./protocol.js";

/** Ctrl+Shift+U: fill the login (or only the 2FA code) on the current page. */
async function fillFromShortcut(tab) {
  if (!webPage(tab)) return;
  await loadLang();
  try {
    const fields = await detectFields(tab.id);
    if (!fields.username && !fields.password && !fields.otp) {
      await showMessage(tab.id, t("no login fields found on this page."));
      return;
    }
    const { logins } = await request("logins", { url: tab.url }, true);
    const onlyCode = fields.otp && !fields.password && !fields.username;
    const candidates = onlyCode ? logins.filter((l) => l.otp) : logins;
    if (candidates.length === 0) {
      await showMessage(
        tab.id,
        onlyCode ? t("no saved login with a 2FA code for this website.") : t("no saved login for this website."),
      );
      return;
    }
    if (candidates.length > 1) {
      try {
        await chrome.action.openPopup();
      } catch {
        await showMessage(tab.id, t("several logins match. Click the Authenticator button to choose one."));
      }
      return;
    }
    await fillLogin(tab, candidates[0].id, fields);
  } catch (error) {
    if (error instanceof AppError && error.code === "no-page") return;
    await showMessage(tab.id, explain(error));
  }
}

startPasskeys();

chrome.commands.onCommand.addListener((command, tab) => {
  if (command === "fill-login") fillFromShortcut(tab);
});

// The popup closes when the app comes to the front for the PIN, so the
// worker waits for the unlock and opens the popup again afterwards.
async function unlockAndReopen() {
  try {
    await request("unlock", {}, true);
    await new Promise((r) => setTimeout(r, 300));
    await chrome.action.openPopup().catch(() => {});
  } catch {
    // The popup shows the state again when it is opened.
  }
}

/** Fill chosen in the popup (which closes as soon as the app shows up). */
async function fillChosen(tabId, loginId) {
  let tab;
  await loadLang();
  try {
    tab = await chrome.tabs.get(tabId);
    if (!webPage(tab)) return;
    const fields = await detectFields(tab.id);
    if (!fields.username && !fields.password && !fields.otp) {
      await showMessage(tab.id, t("no login fields found on this page."));
      return;
    }
    await fillLogin(tab, loginId, fields);
  } catch (error) {
    if (tab && !(error instanceof AppError && error.code === "no-page")) await showMessage(tab.id, explain(error));
  }
}

// ------------------------------------------------------------------ offer to save
//
// Only with "Offer to save logins" on (extension settings). capture.js reports
// what was typed when a sign-in form is sent; the app says whether that login
// is saved; if not, offer.js asks on the page. The password waits in the
// browser's session memory (never on disk) for two minutes at most.

const SITES = ["https://*/*", "http://*/*"];
const OFFER_LIFE = 2 * 60 * 1000;
/** At most this many questions to the app per website in ten minutes. */
const CHECK_LIMIT = 6;

const session = chrome.storage.session;

async function sessionGet(key) {
  return (await session.get(key))[key];
}

/** Registers (or removes) the script that notices sign-ins, to match the setting and the permission. */
async function syncCapture() {
  const { offerSave } = await chrome.storage.local.get("offerSave");
  const allowed = await chrome.permissions.contains({ origins: SITES });
  const registered = await chrome.scripting.getRegisteredContentScripts({ ids: ["capture"] });
  if (offerSave && allowed) {
    if (registered.length === 0) {
      await chrome.scripting.registerContentScripts([
        { id: "capture", js: ["capture.js"], matches: SITES, runAt: "document_idle", allFrames: false },
      ]);
    }
  } else {
    if (registered.length) await chrome.scripting.unregisterContentScripts({ ids: ["capture"] });
    if (offerSave) await chrome.storage.local.set({ offerSave: false });
  }
}

async function allowCheck(host) {
  const now = Date.now();
  const all = (await sessionGet("checks")) || {};
  for (const key of Object.keys(all)) {
    all[key] = all[key].filter((time) => now - time < 10 * 60 * 1000);
    if (all[key].length === 0) delete all[key];
  }
  const times = all[host] || [];
  if (times.length >= CHECK_LIMIT) return false;
  all[host] = [...times, now];
  await session.set({ checks: all });
  return true;
}

async function showOffer(tabId) {
  const key = "offer:" + tabId;
  const offer = await sessionGet(key);
  if (!offer) return;
  if (Date.now() - offer.time > OFFER_LIFE) {
    await session.remove(key);
    return;
  }
  await loadLang();
  const changed = offer.state === "changed";
  const texts = {
    title: changed ? t("Update the saved password for {0}?", offer.host) : t("Save this login for {0}?", offer.host),
    user: offer.username || t("(no user name)"),
    save: changed ? t("Update") : t("Save"),
    later: t("Not now"),
    never: t("Never for this site"),
  };
  try {
    await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["offer.js"] });
    await chrome.scripting.executeScript({
      target: { tabId, frameIds: [0] },
      func: (o) => globalThis.__authenticatorOffer.show(o),
      args: [texts],
    });
  } catch {
    // A page the extension cannot touch (browser pages, the web store).
  }
}

/** capture.js: a sign-in form was sent with this user name and password. */
async function typed(message, sender) {
  const tab = sender.tab;
  if (!tab || sender.frameId !== 0 || !webPage({ url: sender.url })) return;
  const { username, password } = message;
  if (typeof username !== "string" || typeof password !== "string" || username.length > 512 || password.length > 4096) return;
  const { offerSave, neverSave } = await chrome.storage.local.get(["offerSave", "neverSave"]);
  if (!offerSave) return;
  const url = new URL(sender.url);
  const host = url.hostname;
  if ((neverSave || []).includes(host)) return;
  const userKey = "user:" + tab.id;
  if (!password) {
    // First page of a two-step sign-in: keep the user name for the password page.
    await session.set({ [userKey]: { host, username, time: Date.now() } });
    return;
  }
  let user = username;
  if (!user) {
    const earlier = await sessionGet(userKey);
    if (earlier && earlier.host === host && Date.now() - earlier.time < 10 * 60 * 1000) user = earlier.username;
  }
  if (!(await allowCheck(host))) return;
  let answer;
  try {
    // Never brings the app up: while it is locked, nothing is offered.
    answer = await request("check", { url: url.origin, username: user, password }, false);
  } catch {
    return;
  }
  if (answer.state !== "new" && answer.state !== "changed") return;
  await session.set({
    ["offer:" + tab.id]: { url: url.origin, host, username: user, password, state: answer.state, time: Date.now() },
  });
  await showOffer(tab.id);
}

/** offer.js: a button of the card was clicked. */
async function offerAnswered(message, sender) {
  const tab = sender.tab;
  if (!tab || sender.frameId !== 0) return;
  const key = "offer:" + tab.id;
  const offer = await sessionGet(key);
  await session.remove(key);
  if (!offer) return;
  await loadLang();
  if (message.answer === "never") {
    const { neverSave } = await chrome.storage.local.get("neverSave");
    await chrome.storage.local.set({ neverSave: [...new Set([...(neverSave || []), offer.host])].slice(-500) });
  } else if (message.answer === "save" && Date.now() - offer.time <= OFFER_LIFE) {
    try {
      // The user asked for it, so a locked app may come up for the PIN.
      const answer = await request(
        "save",
        { url: offer.url, title: "", username: offer.username, password: offer.password },
        true,
      );
      await showMessage(tab.id, answer.updated ? t("password updated.") : t("login saved."));
    } catch (error) {
      await showMessage(tab.id, explain(error));
    }
  }
}

// Signing in usually loads another page: ask there too, while the offer lasts.
chrome.tabs.onUpdated.addListener((tabId, change) => {
  if (change.status === "complete") showOffer(tabId);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  session.remove(["offer:" + tabId, "user:" + tabId]);
});

chrome.permissions.onRemoved.addListener(() => syncCapture());
chrome.runtime.onStartup.addListener(() => syncCapture());

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !message) return;
  // From the scripts this extension put on a web page.
  if (sender.tab && message.cmd === "typed") {
    typed(message, sender);
    return;
  }
  if (sender.tab && message.cmd === "offer") {
    offerAnswered(message, sender);
    return;
  }
  // Everything else only from the extension's own pages, never from web pages.
  if (!String(sender.url || "").startsWith(chrome.runtime.getURL(""))) return;
  if (message.cmd === "sync-capture") {
    syncCapture().then(() => sendResponse({ ok: true }));
    return true;
  }
  if (message.cmd === "version") {
    sendResponse({ version: VERSION });
    return;
  }
  if (message.cmd === "sync-passkeys") {
    resumePasskeys().then((problem) => sendResponse({ problem }));
    return true;
  }
  if (message && message.cmd === "unlock") {
    unlockAndReopen();
    sendResponse({ ok: true });
  } else if (message && message.cmd === "fill" && Number.isInteger(message.tabId) && typeof message.login === "string") {
    fillChosen(message.tabId, message.login);
    sendResponse({ ok: true });
  }
});

chrome.runtime.onInstalled.addListener(async (details) => {
  // An update of the extension forgets the registered script.
  await syncCapture();
  if (details.reason === "install") {
    const { pairing } = await chrome.storage.local.get("pairing");
    if (!pairing) chrome.runtime.openOptionsPage();
  }
});
