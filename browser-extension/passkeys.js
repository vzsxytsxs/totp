// Passkeys: with "Use passkeys from Authenticator" on, the browser hands every
// passkey request to this extension (webAuthenticationProxy), which passes it
// to the app. The app asks the user, keeps the private keys and signs.
//
// While this is on, the browser does not use its own passkeys (Windows Hello,
// phone, USB key). "Other passkey" in the app gives them back for one minute. Meanwhile websites are told that this PC has
// no passkeys of its own, so it must never last longer than needed.
import { AppError, randomId, request } from "./protocol.js";

/** Optional: only for the button below. */
export const BUTTON_SITES = ["https://www.roblox.com/*"];
const PAUSE = 60 * 1000;
/** Version of this code; a test keeps it equal to the manifest. */
export const VERSION = "2.2.1";
const ALARM = "passkeys-resume";
/** Website request -> id of the request in the app, to cancel it. */
const open = new Map();

/** Puts a button on sign-in pages that only wait for the browser to suggest a passkey. */
const BUTTON = {
  id: "passkey-button",
  js: ["passkey-button.js"],
  matches: BUTTON_SITES,
  runAt: "document_start",
  world: "MAIN",
};

/** Attaches or detaches to match the setting. Returns why it could not, or "". */
export async function syncPasskeys() {
  const proxy = chrome.webAuthenticationProxy;
  const { passkeys } = await chrome.storage.local.get("passkeys");
  const { passkeysPaused = 0 } = await chrome.storage.session.get("passkeysPaused");
  const registered = await chrome.scripting.getRegisteredContentScripts({ ids: [BUTTON.id] });
  try {
    if (passkeys && Date.now() >= passkeysPaused) {
      await proxy.attach();
    } else {
      await proxy.detach();
    }
    const button = passkeys && (await chrome.permissions.contains({ origins: BUTTON_SITES }));
    if (button && !registered.length) await chrome.scripting.registerContentScripts([BUTTON]);
    if (!button && registered.length) await chrome.scripting.unregisterContentScripts({ ids: [BUTTON.id] });
    return "";
  } catch (error) {
    return String((error && error.message) || error);
  }
}

/** Ends the pause (the minute is over, or the user wants Authenticator back). */
export async function resumePasskeys() {
  await chrome.alarms.clear(ALARM);
  await chrome.storage.session.remove("passkeysPaused");
  const problem = await syncPasskeys();
  await badge("");
  return problem;
}

/** Gives passkeys back to the browser for a while. */
async function pause() {
  const until = Date.now() + PAUSE;
  await chrome.storage.session.set({ passkeysPaused: until });
  await chrome.alarms.create(ALARM, { when: until });
  await syncPasskeys();
  await badge("II");
}

async function badge(text) {
  await chrome.action.setBadgeBackgroundColor({ color: "#b45309" });
  await chrome.action.setBadgeText({ text });
}

const SITE_ERRORS = { exists: "InvalidStateError", unsupported: "NotSupportedError", "not-allowed": "SecurityError" };
/** The user (or the website) ended it: nothing is wrong with the connection. */
const ENDED = ["denied", "cancelled", "timeout", "locked", "busy", "failed"];

async function answer(kind, { requestId, requestDetailsJson }) {
  const complete = kind === "create" ? "completeCreateRequest" : "completeGetRequest";
  const id = randomId();
  open.set(requestId, id);
  let result;
  let after = async () => {};
  try {
    const options = JSON.parse(requestDetailsJson);
    // Its own connection: other requests do not wait for the user's answer to this one.
    const { response } = await request("passkey-" + kind, { options }, true, { id, alone: true });
    result = { responseJson: JSON.stringify(response) };
    await badge("");
  } catch (error) {
    const code = error instanceof AppError ? error.code : "";
    result = { error: { name: SITE_ERRORS[code] || "NotAllowedError", message: "Authenticator: " + (code || "failed") } };
    if (code === "elsewhere") after = pause;
    else if (!SITE_ERRORS[code] && !ENDED.includes(code)) {
      // The app cannot be reached: the popup says why. Stay on, so it works again as soon as the app does.
      after = () => badge("!");
    }
  } finally {
    open.delete(requestId);
  }
  // Refused when the website has given up already.
  await chrome.webAuthenticationProxy[complete]({ requestId, ...result }).catch(() => {});
  await after();
}

function cancelled(requestId) {
  const target = open.get(requestId);
  // `wait`: a locked app handles it after the request it belongs to.
  if (target) request("passkey-cancel", { target }, true, { alone: true }).catch(() => {});
}

function listen() {
  const proxy = chrome.webAuthenticationProxy;
  proxy.onIsUvpaaRequest.addListener(({ requestId }) => proxy.completeIsUvpaaRequest({ requestId, isUvpaa: true }));
  proxy.onCreateRequest.addListener((details) => answer("create", details));
  proxy.onGetRequest.addListener((details) => answer("get", details));
  proxy.onRequestCanceled.addListener(cancelled);
}

/** The app updates the files of the extension, but the browser may keep running the old worker. */
export async function reloadIfOld(running = VERSION) {
  const { version } = chrome.runtime.getManifest();
  if (version === running) return;
  const { reloadedFor } = await chrome.storage.local.get("reloadedFor");
  if (reloadedFor === version) return; // Once is enough: never in a loop.
  await chrome.storage.local.set({ reloadedFor: version });
  chrome.runtime.reload();
}

/** For the extension's own pages, which the browser always reads from the folder: is the worker as new as they are? */
export async function checkWorker() {
  const reply = await chrome.runtime.sendMessage({ cmd: "version" }).catch(() => undefined);
  await reloadIfOld((reply && reply.version) || "");
}

/** Called once when the worker starts. */
export function startPasskeys() {
  listen();
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === ALARM) resumePasskeys();
  });
  // The browser forgets the attachment when it closes.
  syncPasskeys();
  reloadIfOld();
}
