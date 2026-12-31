// Generated from crates/flareway-edge/src/service/passkey.ts by `bun run bundle`. Do not edit.
(() => {
  // crates/flareway-edge/src/service/passkey.ts
  var ANSWER_PARTS = ["attestationObject", "authenticatorData", "signature", "userHandle"];
  function element(id, type) {
    const found = document.getElementById(id);
    if (!(found instanceof type))
      throw new Error(`the page has no ${id}`);
    return found;
  }
  function bytes(text) {
    return Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (char) => char.charCodeAt(0));
  }
  function base64Url(buffer) {
    return btoa(Array.from(new Uint8Array(buffer), (byte) => String.fromCharCode(byte)).join("")).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function known(credentials = []) {
    return credentials.map((credential) => ({ ...credential, id: bytes(credential.id) }));
  }
  function ask(options) {
    const challenge = bytes(options.challenge);
    if ("user" in options) {
      const publicKey = {
        ...options,
        challenge,
        user: { ...options.user, id: bytes(options.user.id) },
        excludeCredentials: known(options.excludeCredentials)
      };
      return navigator.credentials.create({ publicKey });
    }
    const publicKey = {
      ...options,
      challenge,
      allowCredentials: known(options.allowCredentials)
    };
    return navigator.credentials.get({ publicKey });
  }
  function encode(passkey) {
    const answered = passkey.response;
    const response = {
      clientDataJSON: base64Url(answered.clientDataJSON)
    };
    for (const part of ANSWER_PARTS) {
      const value = answered[part];
      if (value)
        response[part] = base64Url(value);
    }
    const { id, rawId, type } = passkey;
    return JSON.stringify({ id, rawId: base64Url(rawId), type, extensions: {}, response });
  }
  function explain(error) {
    if (!window.PublicKeyCredential)
      return "This browser does not support passkeys.";
    if (error instanceof Error && error.name === "InvalidStateError") {
      return "This device already has a passkey for you here.";
    }
    return "The passkey was not used. Try again.";
  }
  var form = element("passkey", HTMLFormElement);
  var problem = element("problem", HTMLElement);
  var options = JSON.parse(element("options", HTMLScriptElement).text);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    problem.hidden = true;
    try {
      const passkey = await ask(options);
      if (!passkey)
        throw new Error("the browser gave no passkey");
      form.elements.namedItem("answer").value = encode(passkey);
      form.submit();
    } catch (error) {
      problem.textContent = explain(error);
      problem.hidden = false;
    }
  });
})();
