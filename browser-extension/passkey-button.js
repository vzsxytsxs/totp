// Runs inside the pages of roblox.com, where it can do nothing the page itself
// could not. Some sign-in pages have no passkey button: they wait for the
// browser to suggest a passkey in the user name field, a request the browser
// never hands to an extension. This holds that request and shows a button that
// asks again in the way the browser does hand over.
(() => {
  const get = CredentialsContainer.prototype.get;
  const label = /^pt/i.test(navigator.language) ? "Entrar com passkey" : "Sign in with a passkey";

  function showButton(onClick) {
    const host = document.createElement("div");
    host.style.cssText = "all:initial;";
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Authenticator: " + label;
    button.style.cssText =
      "all:unset;position:fixed;right:16px;bottom:16px;z-index:2147483647;cursor:pointer;padding:10px 16px;" +
      "border-radius:10px;background:#1e293b;color:#fff;font:600 13px system-ui,sans-serif;" +
      "box-shadow:0 8px 30px #0006;border-left:4px solid #2563eb;";
    button.addEventListener("click", onClick);
    host.attachShadow({ mode: "closed" }).append(button);
    document.documentElement.append(host);
    return host;
  }

  PublicKeyCredential.isConditionalMediationAvailable = async () => true;
  CredentialsContainer.prototype.get = function (options) {
    if (!options || options.mediation !== "conditional" || !options.publicKey) return get.call(this, options);
    const { publicKey, signal } = options;
    return new Promise((resolve, reject) => {
      if (signal && signal.aborted) return reject(signal.reason);
      const button = showButton(() => {
        get.call(this, { publicKey, signal }).then(
          (credential) => {
            button.remove();
            resolve(credential);
          },
          () => {}, // The user said no: the button stays for another try.
        );
      });
      if (signal) {
        signal.addEventListener("abort", () => {
          button.remove();
          reject(signal.reason);
        });
      }
    });
  };
})();
