// Asks the browser for a passkey and submits its answer as a normal form. Both the sign-in page and the page that adds a
// passkey carry this script, and its options as JSON.
//
// Why it converts the values itself: some password managers answer with objects that lack the standard `toJSON`.

/** WebAuthn's options as the server sends them: every binary value is base64url text. */
type Encoded<T> = T extends BufferSource
  ? string
  : T extends (infer Item)[]
    ? Encoded<Item>[]
    : T extends object
      ? { [Name in keyof T]: Encoded<T[Name]> }
      : T;

type Options = Encoded<PublicKeyCredentialCreationOptions> | Encoded<PublicKeyCredentialRequestOptions>;

const ANSWER_PARTS = ["attestationObject", "authenticatorData", "signature", "userHandle"] as const;
type AnswerPart = (typeof ANSWER_PARTS)[number];

function element<T extends HTMLElement>(id: string, type: new () => T): T {
  const found = document.getElementById(id);
  if (!(found instanceof type)) throw new Error(`the page has no ${id}`);
  return found;
}

function bytes(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (char) => char.charCodeAt(0));
}

function base64Url(buffer: ArrayBuffer): string {
  return btoa(Array.from(new Uint8Array(buffer), (byte) => String.fromCharCode(byte)).join(""))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function known(credentials: Encoded<PublicKeyCredentialDescriptor>[] = []): PublicKeyCredentialDescriptor[] {
  return credentials.map(
    (credential) => ({ ...credential, id: bytes(credential.id) }) as PublicKeyCredentialDescriptor,
  );
}

/** Asks for a new passkey when the options name a user, and for an existing one otherwise. */
function ask(options: Options): Promise<Credential | null> {
  const challenge = bytes(options.challenge);
  if ("user" in options) {
    const publicKey = {
      ...options,
      challenge,
      user: { ...options.user, id: bytes(options.user.id) },
      excludeCredentials: known(options.excludeCredentials),
    } as PublicKeyCredentialCreationOptions;
    return navigator.credentials.create({ publicKey });
  }
  const publicKey = {
    ...options,
    challenge,
    allowCredentials: known(options.allowCredentials),
  } as PublicKeyCredentialRequestOptions;
  return navigator.credentials.get({ publicKey });
}

function encode(passkey: PublicKeyCredential): string {
  const answered = passkey.response as AuthenticatorResponse & Partial<Record<AnswerPart, ArrayBuffer | null>>;
  const response: Partial<Record<AnswerPart | "clientDataJSON", string>> = {
    clientDataJSON: base64Url(answered.clientDataJSON),
  };
  for (const part of ANSWER_PARTS) {
    const value = answered[part];
    if (value) response[part] = base64Url(value);
  }
  const { id, rawId, type } = passkey;
  return JSON.stringify({ id, rawId: base64Url(rawId), type, extensions: {}, response });
}

function explain(error: unknown): string {
  if (!window.PublicKeyCredential) return "This browser does not support passkeys.";
  if (error instanceof Error && error.name === "InvalidStateError") {
    return "This device already has a passkey for you here.";
  }
  return "The passkey was not used. Try again.";
}

const form = element("passkey", HTMLFormElement);
const problem = element("problem", HTMLElement);
const options: Options = JSON.parse(element("options", HTMLScriptElement).text);

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  problem.hidden = true;
  try {
    // Why no check of the class: a password manager's own object is none of the browser's.
    const passkey = (await ask(options)) as PublicKeyCredential | null;
    if (!passkey) throw new Error("the browser gave no passkey");
    (form.elements.namedItem("answer") as HTMLInputElement).value = encode(passkey);
    form.submit();
  } catch (error) {
    problem.textContent = explain(error);
    problem.hidden = false;
  }
});
