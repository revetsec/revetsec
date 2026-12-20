"use strict";

const page = document.body;
const csrf = page.dataset.csrf;
const status = document.getElementById("status");
const step = page.dataset.step;
const show = (id, visible) => { document.getElementById(id).hidden = !visible; };
show("login", step === "login" || step === "password");
show("password-needed", step === "password");
show("reset", step === "login" && document.getElementById("reset").dataset.unavailable !== "true");
show("second-factor", step === "second-factor");
show("review", step === "review");
show("account", step === "account");
let upgradeAbort = null;

function report(message) {
  status.textContent = message;
}

async function call(path, extraHeaders = {}, body = null) {
  const headers = { "X-CSRF-Token": csrf, ...extraHeaders };
  if (body !== null) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method: "POST", credentials: "same-origin", cache: "no-store", headers,
    body: body === null ? null : JSON.stringify(body)
  });
  if (!response.ok) throw new Error((await response.text()).slice(0, 160));
  return response;
}

function managementHeaders() {
  const input = document.getElementById("management-access");
  const key = input.value;
  input.value = "";
  return { "X-Demo-Access-Key": key };
}

async function ceremony(startPath, finishPath, creation, startHeaders = {}) {
  if (upgradeAbort) upgradeAbort.abort(); // The browser runs one ceremony at a time.
  if (!window.PublicKeyCredential ||
      !PublicKeyCredential.parseCreationOptionsFromJSON ||
      !PublicKeyCredential.parseRequestOptionsFromJSON) {
    report("This browser does not support the required WebAuthn JSON API.");
    return false;
  }
  try {
    const started = await (await call(startPath, startHeaders)).json();
    const options = creation
      ? PublicKeyCredential.parseCreationOptionsFromJSON(started.publicKey)
      : PublicKeyCredential.parseRequestOptionsFromJSON(started.publicKey);
    if (document.getElementById("security-key").checked) {
      options.hints = ["security-key"];
      if (creation) options.authenticatorSelection = {
        ...options.authenticatorSelection, authenticatorAttachment: "cross-platform"
      };
    }
    const credential = creation
      ? await navigator.credentials.create({ publicKey: options })
      : await navigator.credentials.get({ publicKey: options });
    if (!credential || !credential.toJSON) throw new Error("Browser ceremony was cancelled.");
    report(await (await call(finishPath, { "X-Ceremony-Id": started.ceremonyId },
      credential.toJSON())).text());
    if (finishPath === "/sign-in/finish" || finishPath === "/second-factor/finish") window.location.reload();
    return true;
  } catch (error) {
    if (error instanceof DOMException && (error.name === "NotAllowedError" ||
        error.name === "AbortError")) report("Browser ceremony cancelled.");
    else report(error instanceof Error ? error.message : "Operation failed.");
    return false;
  }
}

// After a password sign-in the browser may save a passkey without asking. The user did not start this, so a browser that
// cannot do it, a refusal and a failure stay silent. The server sends the owner a message about every passkey and
// security key it stores.
async function upgrade() {
  if (!window.PublicKeyCredential || !PublicKeyCredential.parseCreationOptionsFromJSON
      || !PublicKeyCredential.getClientCapabilities) return;
  try {
    if (!(await PublicKeyCredential.getClientCapabilities()).conditionalCreate) return;
    upgradeAbort = new AbortController();
    const started = await (await call("/register/upgrade/start")).json();
    const credential = await navigator.credentials.create({
      publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(started.publicKey),
      mediation: started.mediation, signal: upgradeAbort.signal
    });
    if (credential) report(await (await call("/register/finish",
      { "X-Ceremony-Id": started.ceremonyId }, credential.toJSON())).text());
  } catch { /* The password sign-in itself succeeded. */ }
  finally { upgradeAbort = null; }
}

async function action(work) {
  try { await work(); }
  catch (error) { report(error instanceof Error ? error.message : "Operation failed."); }
}

document.getElementById("access-login").addEventListener("click", () => action(async () => {
  const key = document.getElementById("access").value;
  await call("/access-login", { "X-Demo-Access-Key": key });
  window.location.reload();
}));
document.getElementById("sign-in").addEventListener("click", () =>
  ceremony("/sign-in/start", "/sign-in/finish", false));
document.getElementById("register").addEventListener("click", () =>
  ceremony("/register/start", "/register/finish", true, managementHeaders()));
document.getElementById("register-security-key")?.addEventListener("click", () =>
  ceremony("/register/security-key/start", "/register/finish", true, managementHeaders()));
document.getElementById("second-factor-sign-in").addEventListener("click", () =>
  ceremony("/second-factor/start", "/second-factor/finish", false));
document.getElementById("reset-start").addEventListener("click", () => action(async () =>
  report(await (await call("/reset/start")).text())));
document.getElementById("reset-finish").addEventListener("click", () => action(async () => {
  await call("/reset/finish", { "X-Demo-Reset-Code": document.getElementById("reset-code").value,
    "X-Demo-Access-Key": document.getElementById("new-password").value });
  window.location.reload();
}));
document.getElementById("review-finish").addEventListener("click", () => action(async () => {
  await call("/review/finish");
  window.location.reload();
}));
document.getElementById("reauth").addEventListener("click", () =>
  ceremony("/reauth/start", "/reauth/finish", false));
document.getElementById("sensitive").addEventListener("click", () => action(async () =>
  report(await (await call("/sensitive")).text())));
document.getElementById("logout").addEventListener("click", () => action(async () => {
  await call("/logout");
  window.location.reload();
}));
async function showCredentials() {
  const credentials = (await (await call("/credentials/list")).json()).credentials;
  const list = document.getElementById("credentials");
  list.replaceChildren();
  for (const credential of credentials) {
    const id = credential.credentialId;
    const item = document.createElement("li");
    const label = document.createElement("span");
    const provider = credential.metadataAvailable
      ? (credential.aaguid || "provider not reported") : "display metadata unavailable";
    const sync = !credential.metadataAvailable ? "unknown sync state"
      : !credential.backupEligible ? "device-bound"
      : credential.backedUp ? "synced/backed up" : "backup eligible, not backed up";
    const use = credential.mode === "SECURITY_KEY" ? "; second factor"
      : credential.mode === "PASSKEY_UPGRADE" ? "; created automatically" : "";
    label.textContent = `${id.slice(0, 12)}… — ${provider}; ${sync}${use} `;
    const remove = document.createElement("button");
    remove.textContent = "Remove";
    remove.addEventListener("click", () => action(async () => {
      if (await ceremony("/credentials/self-remove/start", "/credentials/self-remove/finish",
          false, { "X-Credential-Id": id })) {
        report(await (await call("/credentials/self-remove", { "X-Credential-Id": id })).text());
        item.remove();
      }
    }));
    const recoveryRemove = document.createElement("button");
    recoveryRemove.textContent = step === "review" ? "Remove" : "Management/recovery remove";
    recoveryRemove.addEventListener("click", () => action(async () => {
      report(await (await call("/credentials/remove",
        { "X-Credential-Id": id, ...(step === "review" ? {} : managementHeaders()) })).text());
      item.remove();
    }));
    if (step === "review") item.append(label, recoveryRemove);
    else item.append(label, remove, recoveryRemove);
    list.append(item);
  }
  if (credentials.length === 0) report("No passkeys registered.");
}

document.getElementById("list").addEventListener("click", () => action(showCredentials));
if (step === "review") action(showCredentials);
if (page.dataset.upgrade === "true") upgrade();
