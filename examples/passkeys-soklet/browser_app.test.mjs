// Copyright 2026 Revetware LLC. Licensed under the Apache License, Version 2.0.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { runInNewContext } from "node:vm";

const source = await readFile(new URL("./src/main/resources/passkeys/app.js", import.meta.url), "utf8");
const copy = (value) => JSON.parse(JSON.stringify(value));

// The same members as the /credentials/list answer in PasskeyApp.
const credential = (credentialId, state = {}) => ({ credentialId, metadataAvailable: true, mode: "PASSKEY", backupEligible: false,
  backedUp: false, userVerifiedAtRegistration: true, aaguid: null, ...state });

function browserPage({ checked = false, creation, cancelled = false, credentials = [credential("AQID")], step = "account",
  upgrade = false, capabilities = {}, mediation }) {
  const elements = new Map();
  function element(id) {
    if (!elements.has(id)) elements.set(id, {
      checked: id === "security-key" && checked, value: "demo-management-approval",
      textContent: "", listeners: new Map(), children: [], removed: false, dataset: {},
      append(...children) { this.children.push(...children); },
      replaceChildren() { this.children = []; },
      remove() { this.removed = true; },
      addEventListener(event, listener) { this.listeners.set(event, listener); }
    });
    return elements.get(id);
  }
  const originalOptions = creation ? {
    rp: { id: "passkeys.example.test", name: "Demo" },
    user: { id: "AQID", name: "demo", displayName: "Demo account" },
    challenge: "BAUG", pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: { residentKey: "required", requireResidentKey: true,
      userVerification: "required" }, attestation: "none", extensions: { credProps: true }
  } : {
    rpId: "passkeys.example.test", challenge: "BAUG", userVerification: "required", timeout: 300_000
  };
  const browserCalls = [];
  const requests = [];
  const parsers = [];
  let reloads = 0;
  const settled = () => new Promise((resolve) => setImmediate(resolve));
  const browserCredential = { toJSON: () => ({ type: "public-key", id: "AQID" }) };
  const PublicKeyCredential = {
    parseCreationOptionsFromJSON(options) { parsers.push("creation"); return copy(options); },
    parseRequestOptionsFromJSON(options) { parsers.push("request"); return copy(options); },
    async getClientCapabilities() { return capabilities; }
  };
  runInNewContext(source, {
    document: { body: { dataset: { csrf: "test-csrf", step, upgrade: String(upgrade) } },
      getElementById: element, createElement: (tag) => element(Symbol(tag)) },
    window: { PublicKeyCredential, location: { reload() { reloads++; } } },
    PublicKeyCredential, DOMException, AbortController,
    navigator: { credentials: {
      async create(options) { browserCalls.push({ method: "create", options: copy(options) }); if (cancelled) throw new DOMException("Test-only cancel", "NotAllowedError"); return browserCredential; },
      async get(options) { browserCalls.push({ method: "get", options: copy(options) }); if (cancelled) throw new DOMException("Test-only cancel", "NotAllowedError"); return browserCredential; }
    } },
    async fetch(path, options) {
      requests.push({ path, options: copy(options) });
      return { ok: true,
        async json() { return path === "/credentials/list"
          ? { credentialIds: credentials.map(({ credentialId }) => credentialId), credentials: copy(credentials) }
          : { ceremonyId: "test-ceremony", publicKey: copy(originalOptions), ...(mediation && { mediation }) }; },
        async text() { return path.endsWith("remove") ? "Passkey removed." : "Ceremony completed."; }
      };
    }
  });
  return {
    originalOptions, browserCalls, requests, parsers, settled, element,
    async click(id) {
      await element(id).listeners.get("click")();
      assert.equal(element("status").textContent, "Ceremony completed.");
    },
    async list() {
      await element("list").listeners.get("click")();
      return { labels: element("credentials").children.map((item) => item.children[0].textContent.trim()),
        status: element("status").textContent };
    },
    async removeCredential(recovery = false) {
      await element("list").listeners.get("click")();
      const item = element("credentials").children[0];
      await item.children[recovery ? 2 : 1].listeners.get("click")();
      return { removed: item.removed, status: element("status").textContent };
    },
    get reloads() { return reloads; }
  };
}

test("physical-key registration preserves discoverability and verification requirements", async () => {
  const page = browserPage({ checked: true, creation: true });
  await page.click("register");
  assert.deepEqual(page.parsers, ["creation"]);
  assert.deepEqual(page.browserCalls, [{ method: "create", options: { publicKey: {
    ...page.originalOptions, hints: ["security-key"], authenticatorSelection: {
      ...page.originalOptions.authenticatorSelection, authenticatorAttachment: "cross-platform"
    }
  } } }]);
  assert.deepEqual(page.requests.map(({ path }) => path), ["/register/start", "/register/finish"]);
  assert.equal(page.requests[1].options.headers["X-Ceremony-Id"], "test-ceremony");
});

test("ordinary registration leaves authenticator choice unrestricted", async () => {
  const page = browserPage({ checked: false, creation: true });
  await page.click("register");
  assert.deepEqual(page.browserCalls, [{ method: "create", options: { publicKey: page.originalOptions } }]);
  assert.equal("hints" in page.browserCalls[0].options.publicKey, false);
  assert.equal("authenticatorAttachment" in page.browserCalls[0].options.publicKey.authenticatorSelection, false);
});

test("physical-key sign-in and reauthentication use only the security-key hint", async () => {
  for (const [button, start, finish] of [["sign-in", "/sign-in/start", "/sign-in/finish"],
    ["reauth", "/reauth/start", "/reauth/finish"]]) {
    const page = browserPage({ checked: true, creation: false });
    await page.click(button);
    assert.deepEqual(page.parsers, ["request"]);
    assert.deepEqual(page.browserCalls, [{ method: "get", options: { publicKey: {
      ...page.originalOptions, hints: ["security-key"]
    } } }]);
    assert.equal("authenticatorSelection" in page.browserCalls[0].options.publicKey, false);
    assert.deepEqual(page.requests.map(({ path }) => path), [start, finish]);
    assert.equal(page.reloads, button === "sign-in" ? 1 : 0);
  }
});

test("the credential list describes each passkey without its full ID", async () => {
  const id = "AQIDBAUGBwgJCgsMDQ4PEA";
  const page = browserPage({ checked: false, creation: false, credentials: [
    credential(id, { aaguid: "00010203-0405-0607-0809-0a0b0c0d0e0f", backupEligible: true, backedUp: true }),
    credential(id, { backupEligible: true }), credential(id), { credentialId: id, metadataAvailable: false }] });
  assert.deepEqual((await page.list()).labels, [
    "AQIDBAUGBwgJ… — 00010203-0405-0607-0809-0a0b0c0d0e0f; synced/backed up",
    "AQIDBAUGBwgJ… — provider not reported; backup eligible, not backed up",
    "AQIDBAUGBwgJ… — provider not reported; device-bound",
    "AQIDBAUGBwgJ… — display metadata unavailable; unknown sync state"]);
});

test("only the section for the current step of the sign-in is visible", () => {
  const sections = { login: ["login", "reset"], password: ["login", "password-needed"], "second-factor": ["second-factor"],
    review: ["review"], account: ["account"] };
  for (const [step, visible] of Object.entries(sections)) {
    const page = browserPage({ creation: true, step });
    assert.deepEqual(["login", "password-needed", "reset", "second-factor", "review", "account"]
      .filter((id) => !page.element(id).hidden).sort(), visible.sort(), step);
  }
});

test("a browser with conditional create saves a passkey after the password sign-in", async () => {
  const page = browserPage({ creation: true, upgrade: true, mediation: "conditional", capabilities: { conditionalCreate: true } });
  await page.settled();
  assert.deepEqual(page.requests.map(({ path }) => path), ["/register/upgrade/start", "/register/finish"]);
  assert.equal(page.browserCalls[0].options.mediation, "conditional");
  assert.deepEqual(page.browserCalls[0].options.publicKey, page.originalOptions);
});

test("the automatic passkey stays silent when the browser cannot or will not create it", async () => {
  for (const [state, paths] of [[{ capabilities: {} }, []], [{ upgrade: false, capabilities: { conditionalCreate: true } }, []],
    [{ capabilities: { conditionalCreate: true }, cancelled: true }, ["/register/upgrade/start"]]]) {
    const page = browserPage({ creation: true, upgrade: true, mediation: "conditional", ...state });
    await page.settled();
    assert.deepEqual(page.requests.map(({ path }) => path), paths);
    assert.equal(page.element("status").textContent, "");
  }
});

test("a security key is added with the password and completes a sign-in", async () => {
  const added = browserPage({ creation: true });
  await added.click("register-security-key");
  assert.deepEqual(added.requests.map(({ path }) => path), ["/register/security-key/start", "/register/finish"]);
  assert.equal(added.requests[0].options.headers["X-Demo-Access-Key"], "demo-management-approval");
  const used = browserPage({ creation: false, step: "second-factor" });
  await used.click("second-factor-sign-in");
  assert.deepEqual(used.requests.map(({ path }) => path), ["/second-factor/start", "/second-factor/finish"]);
  assert.equal(used.reloads, 1);
});

test("the review after a password reset lists and removes passkeys without another approval", async () => {
  const page = browserPage({ creation: false, step: "review",
    credentials: [credential("AQID", { mode: "PASSKEY_UPGRADE" })] });
  await page.settled();
  const [item] = page.element("credentials").children;
  assert.equal(item.children[0].textContent.trim(), "AQID… — provider not reported; device-bound; created automatically");
  assert.equal(item.children.length, 2);
  await item.children[1].listeners.get("click")();
  assert.deepEqual(page.requests.map(({ path }) => path), ["/credentials/list", "/credentials/remove"]);
  assert.equal("X-Demo-Access-Key" in page.requests[1].options.headers, false);
  assert.equal(item.removed, true);
});

test("an empty credential list says so", async () => {
  const page = browserPage({ checked: false, creation: false, credentials: [] });
  assert.deepEqual(await page.list(), { labels: [], status: "No passkeys registered." });
});

test("self-service removal uses selected reauthentication without management authority", async () => {
  const page = browserPage({ checked: false, creation: false });
  const outcome = await page.removeCredential();
  assert.deepEqual(outcome, { removed: true, status: "Passkey removed." });
  assert.deepEqual(page.requests.map(({ path }) => path), ["/credentials/list",
    "/credentials/self-remove/start", "/credentials/self-remove/finish", "/credentials/self-remove"]);
  for (const { options } of page.requests) assert.equal("X-Demo-Access-Key" in options.headers, false);
  assert.equal(page.requests[1].options.headers["X-Credential-Id"], "AQID");
  assert.equal(page.requests[3].options.headers["X-Credential-Id"], "AQID");
  assert.deepEqual(JSON.parse(page.requests[2].options.body), { type: "public-key", id: "AQID" });
});

test("cancelled self-service reauthentication cannot remove or fall back to management", async () => {
  const page = browserPage({ checked: false, creation: false, cancelled: true });
  assert.deepEqual(await page.removeCredential(), { removed: false, status: "Browser ceremony cancelled." });
  assert.deepEqual(page.requests.map(({ path }) => path), ["/credentials/list", "/credentials/self-remove/start"]);
  for (const { options } of page.requests) assert.equal("X-Demo-Access-Key" in options.headers, false);
});

test("explicit management recovery removal retains its separate approval key", async () => {
  const page = browserPage({ checked: false, creation: false });
  assert.deepEqual(await page.removeCredential(true), { removed: true, status: "Passkey removed." });
  assert.deepEqual(page.requests.map(({ path }) => path), ["/credentials/list", "/credentials/remove"]);
  assert.equal(page.requests[1].options.headers["X-Demo-Access-Key"], "demo-management-approval");
  assert.equal(page.browserCalls.length, 0);
});
