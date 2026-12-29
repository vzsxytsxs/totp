// Language of the extension: the one chosen in the Authenticator app, which
// sends it with every answer. English until the app has answered once.
// The English text is the key; {0}, {1} mark where a value goes.

const PT = {
  // popup
  "Checking…": "Verificando…",
  "Enter your PIN in the Authenticator window…": "Digite seu PIN na janela do Authenticator…",
  "Authenticator is locked.": "O Authenticator está bloqueado.",
  Unlock: "Desbloquear",
  "Connect…": "Conectar…",
  "No saved login for this website.": "Nenhum login salvo para este site.",
  "Save login from this page": "Salvar o login desta página",
  "Fill in this login": "Preencher este login",
  "(no user name)": "(sem nome de usuário)",
  "Enter the password.": "Digite a senha.",
  "Password updated in Authenticator.": "Senha atualizada no Authenticator.",
  "Saved in Authenticator.": "Salvo no Authenticator.",
  "Authenticator is locked. Unlock it, then save again.": "O Authenticator está bloqueado. Desbloqueie e salve de novo.",
  "Open a website to fill in a login.": "Abra um site para preencher um login.",
  "Connect this browser to the Authenticator app to fill in your logins.":
    "Conecte este navegador ao app Authenticator para preencher seus logins.",
  "Save this login in Authenticator": "Salvar este login no Authenticator",
  Title: "Título",
  "User name or email": "Usuário ou e-mail",
  Password: "Senha",
  Save: "Salvar",
  Cancel: "Cancelar",
  Settings: "Configurações",
  // shortcut and messages on the page
  "no login fields found on this page.": "nenhum campo de login encontrado nesta página.",
  "no saved login with a 2FA code for this website.": "nenhum login salvo com código 2FA para este site.",
  "no saved login for this website.": "nenhum login salvo para este site.",
  "several logins match. Click the Authenticator button to choose one.":
    "há mais de um login para este site. Clique no botão do Authenticator para escolher.",
  "password updated.": "senha atualizada.",
  "login saved.": "login salvo.",
  // offer to save
  "Save this login for {0}?": "Salvar este login de {0}?",
  "Update the saved password for {0}?": "Atualizar a senha salva de {0}?",
  "Not now": "Agora não",
  "Never for this site": "Nunca neste site",
  Update: "Atualizar",
  // options
  "Authenticator extension": "Extensão do Authenticator",
  "Fills in the logins and 2FA codes saved in the Authenticator app on this PC. The extension talks only to the app, only while it is unlocked, and never over the internet.":
    "Preenche os logins e códigos 2FA salvos no app Authenticator deste PC. A extensão conversa só com o app, só enquanto ele está desbloqueado, e nunca pela internet.",
  "Connection with the app": "Conexão com o app",
  "Test connection": "Testar conexão",
  Disconnect: "Desconectar",
  "This browser is not connected yet. Open the Authenticator app on this PC, then:":
    "Este navegador ainda não está conectado. Abra o app Authenticator neste PC e depois:",
  "Name for this browser (shown in the app)": "Nome deste navegador (aparece no app)",
  Connect: "Conectar",
  "Check that Authenticator shows this code, then click Allow there:":
    "Confira se o Authenticator mostra este código e clique em Permitir lá:",
  "Waiting for your answer in the app…": "Aguardando sua resposta no app…",
  'Connected to Authenticator as "{0}" since {1}.': 'Conectado ao Authenticator como "{0}" desde {1}.',
  "Connected. You can now fill in logins on websites.": "Conectado. Agora você pode preencher logins nos sites.",
  "The connection was denied in Authenticator.": "A conexão foi negada no Authenticator.",
  "Testing…": "Testando…",
  "Works. Authenticator is unlocked.": "Funciona. O Authenticator está desbloqueado.",
  "Works. Authenticator is locked right now; it asks for the PIN when you fill in a login.":
    "Funciona. O Authenticator está bloqueado agora; ele pede o PIN quando você preencher um login.",
  "Disconnected. You can also remove this browser in the app (Tools → Browser integration).":
    "Desconectado. Você também pode remover este navegador no app (Ferramentas → Integração com o navegador).",
  "Offer to save logins": "Oferecer para salvar logins",
  "Ask to save a login when I sign in with one that is not in Authenticator yet":
    "Perguntar se quero salvar quando eu entrar com um login que ainda não está no Authenticator",
  "For this, the browser asks you to let the extension read the websites you visit: it needs to see the sign-in form when you send it. What you type is only compared with the Authenticator app on this PC; nothing goes over the internet. While Authenticator is locked, nothing is asked.":
    "Para isso, o navegador pede que você deixe a extensão ler os sites que você visita: ela precisa ver o formulário de login quando você o envia. O que você digita só é comparado com o app Authenticator neste PC; nada vai pela internet. Enquanto o Authenticator está bloqueado, nada é perguntado.",
  "Tip: turn off the browser's own offer to save passwords (in its settings, under Passwords), so the two do not ask at the same time.":
    "Dica: desligue a oferta do próprio navegador para salvar senhas (nas configurações dele, em Senhas), para os dois não perguntarem ao mesmo tempo.",
  "The permission was not given, so this stays off.": "A permissão não foi dada, então isto continua desligado.",
  "Never asked on: {0}": "Nunca perguntar em: {0}",
  "Ask again on these sites": "Voltar a perguntar nesses sites",
  Passkeys: "Passkeys",
  "Use passkeys from Authenticator": "Usar as passkeys do Authenticator",
  "When a website asks for a passkey, the Authenticator window opens to create it or to sign in. The passkeys stay encrypted in the app on this PC.":
    "Quando um site pede uma passkey, a janela do Authenticator abre para criá-la ou para entrar. As passkeys ficam criptografadas no app deste PC.",
  'While this is on, the browser does not use passkeys of your phone, Windows Hello or a USB key. To use one of those, click "Other passkey" in the Authenticator window, or turn this off.':
    'Enquanto isto está ligado, o navegador não usa passkeys do celular, do Windows Hello ou de uma chave USB. Para usar uma dessas, clique em "Outra passkey" na janela do Authenticator, ou desligue isto.',
  "The browser does not hand over its passkey requests: {0}": "O navegador não está repassando os pedidos de passkey: {0}",
  "How to use it": "Como usar",
  "On a login page, click the Authenticator button in the toolbar and choose the login.":
    "Em uma página de login, clique no botão do Authenticator na barra de ferramentas e escolha o login.",
  "Or press Ctrl+Shift+U: it fills in the user name and password, or the 2FA code on the next page. To change the shortcut, open thorium://extensions/shortcuts (or chrome://extensions/shortcuts).":
    "Ou aperte Ctrl+Shift+U: preenche o usuário e a senha, ou o código 2FA na página seguinte. Para mudar o atalho, abra thorium://extensions/shortcuts (ou chrome://extensions/shortcuts).",
  "If Authenticator is locked, its window comes up and asks for your PIN first.":
    "Se o Authenticator estiver bloqueado, a janela dele aparece e pede seu PIN primeiro.",
  'To save a login, use "Save login from this page" in the toolbar button after typing it on the page.':
    'Para salvar um login, use "Salvar o login desta página" no botão da barra de ferramentas depois de digitá-lo na página.',
  // errors
  "The Authenticator app is not set up for browsers yet. In the app, open Tools → Browser integration and turn it on. Then restart the browser.":
    "O app Authenticator ainda não está preparado para navegadores. No app, abra Ferramentas → Integração com o navegador e ative. Depois reinicie o navegador.",
  "The Authenticator app does not recognise this copy of the extension. Load the extension from the folder shown in the app (Tools → Browser integration).":
    "O app Authenticator não reconhece esta cópia da extensão. Carregue a extensão da pasta mostrada no app (Ferramentas → Integração com o navegador).",
  "Browser integration is turned off in the Authenticator app (Tools → Browser integration).":
    "A integração com o navegador está desligada no app Authenticator (Ferramentas → Integração com o navegador).",
  "This browser is not connected to Authenticator yet.": "Este navegador ainda não está conectado ao Authenticator.",
  "Authenticator no longer knows this browser. Connect it again.":
    "O Authenticator não conhece mais este navegador. Conecte de novo.",
  "The request was denied in Authenticator.": "O pedido foi negado no Authenticator.",
  "Authenticator did not answer. Try again.": "O Authenticator não respondeu. Tente de novo.",
  "Could not reach the Authenticator app. Make sure it is installed and running.":
    "Não foi possível falar com o app Authenticator. Confira se ele está instalado e aberto.",
  "That login is not saved for this website.": "Esse login não está salvo para este site.",
  "That login no longer exists in Authenticator.": "Esse login não existe mais no Authenticator.",
  "The request expired. Check the clock of this PC and try again.":
    "O pedido expirou. Confira o relógio deste PC e tente de novo.",
  "Authenticator is busy with another request. Try again.": "O Authenticator está ocupado com outro pedido. Tente de novo.",
  "This page cannot be filled in.": "Esta página não pode ser preenchida.",
  "Something went wrong ({0}).": "Algo deu errado ({0}).",
};

let lang = "en";

/** Reads the saved language; call before the first `t`. */
export async function loadLang() {
  const saved = await chrome.storage.local.get("lang");
  lang = saved.lang === "pt" ? "pt" : "en";
  return lang;
}

/** Called with the language of every answer of the app. */
export async function rememberLang(code) {
  const next = code === "pt" ? "pt" : "en";
  if (next === lang) return;
  lang = next;
  await chrome.storage.local.set({ lang });
}

export function t(text, ...args) {
  const pattern = (lang === "pt" && PT[text]) || text;
  return pattern.replace(/\{(\d)\}/g, (whole, index) => (index in args ? String(args[index]) : whole));
}

/** A date written the way the chosen language does. */
export function dateText(time) {
  return new Date(time).toLocaleDateString(lang === "pt" ? "pt-BR" : "en-US");
}

/** Translates the elements marked with `data-t` (their English text is the key). */
export function localize(root = document) {
  for (const el of root.querySelectorAll("[data-t]")) {
    if (!el.dataset.t) el.dataset.t = el.textContent.replace(/\s+/g, " ").trim();
    el.textContent = t(el.dataset.t);
  }
  document.documentElement.lang = lang;
}

/** Runs `callback` when the app turns out to use another language. */
export function onLangChange(callback) {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.lang) {
      lang = changes.lang.newValue === "pt" ? "pt" : "en";
      callback();
    }
  });
}

export const translationKeys = Object.keys(PT);
