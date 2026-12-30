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
  upgrade = false, capabilities = {}, mediation, signals, read, uncertain,
  optIn = !!signals, hasChannel = true, onRemoval, removalText = "Passkey removed." }) {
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
  let channel;
  Object.assign(PublicKeyCredential, signals);
  element("signal-opt-in").checked = optIn;
  runInNewContext(source, {
    btoa, atob, location: { hostname: "passkeys.example.test" },
    BroadcastChannel: hasChannel ? class { constructor() { channel = this; } postMessage() {} } : undefined,
    document: { body: { dataset: { csrf: "test-csrf", step, ...(signals && context), upgrade: String(upgrade) } },
      getElementById: element, createElement: (tag) => element(Symbol(tag)) },
    window: { PublicKeyCredential, location: { reload() { reloads++; } } },
    PublicKeyCredential, DOMException, AbortController,
    navigator: { credentials: {
      async create(options) { browserCalls.push({ method: "create", options: copy(options) }); if (cancelled) throw new DOMException("Test-only cancel", "NotAllowedError"); return browserCredential; },
      async get(options) { browserCalls.push({ method: "get", options: copy(options) }); if (cancelled) throw new DOMException("Test-only cancel", "NotAllowedError"); return browserCredential; }
    } },
    async fetch(path, options) {
      requests.push({ path, options: copy(options) });
      if (options.headers["X-Passkey-Signal"]) return { ok: true, json: read };
      if (uncertain && path.endsWith("remove")) return { ok: false, text: async () => "Uncertain." };
      return { ok: true,
        async json() { return path === "/credentials/list"
          ? { credentialIds: credentials.map(({ credentialId }) => credentialId), credentials: copy(credentials) }
          : { ceremonyId: "test-ceremony", publicKey: copy(originalOptions), ...(mediation && { mediation }) }; },
        async text() {
          if (!path.endsWith("remove")) return "Ceremony completed.";
          onRemoval?.();
          return removalText;
        }
      };
    }
  });
  return {
    originalOptions, browserCalls, requests, parsers, settled, element,
    invalidate() { channel.onmessage(); },
    trigger(id) { return element(id).listeners.get("click")(); },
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

const context = { rp: "passkeys.example.test", handle: "AQID", generation: "a", context: "current-session" };
const snapshot = { rpId: context.rp, userId: context.handle, generation: context.generation, context: context.context,
  revision: "8", complete: true, count: 2, credentialIds: ["BAUG", "BwgJ"] };

for (const [label, settings] of [["opted out", { optIn: false }], ["no cross-tab channel", { hasChannel: false }],
  ["account under review", { step: "review" }]]) {
  test(`no signal snapshot or browser call when ${label}`, async () => {
    let reads = 0, sent = 0;
    const page = browserPage({ ...settings, signals: { signalAllAcceptedCredentials() { sent++; } },
      read: () => { reads++; return snapshot; } });
    await page.trigger("signal-list");
    assert.equal(reads, 0);
    assert.equal(sent, 0);
  });
}

test("a confirmed removal still listed in both snapshots suppresses either browser method", async () => {
  for (const method of ["signalAllAcceptedCredentials", "signalUnknownCredential"]) {
    let reads = 0, sent = 0;
    const page = browserPage({ signals: { [method]() { sent++; } },
      read: () => { reads++; return { ...snapshot, removed: "AQID", credentialIds: ["AQID", "BAUG"] }; } });
    assert.deepEqual(await page.removeCredential(true), { removed: true, status: "Passkey removed." });
    assert.equal(reads, 2);
    assert.equal(sent, 0);
  }
});

test("matching snapshots with duplicate or noncanonical IDs are invalid on their own", async () => {
  for (const credentialIds of [["BAUG", "BAUG"], ["BAUG", "AQID="], ["BAUG", "AB"], ["BAUG", "A"]]) {
    let sent = 0;
    const page = browserPage({ signals: { signalAllAcceptedCredentials() { sent++; } },
      read: () => ({ ...snapshot, credentialIds }) });
    await page.trigger("signal-list");
    assert.equal(sent, 0);
  }
});

test("profile details must agree on both reads", async () => {
  for (const field of ["name", "displayName"]) {
    let reads = 0, sent = 0;
    const page = browserPage({ signals: { signalCurrentUserDetails() { sent++; } },
      read: () => ({ ...snapshot, name: "demo", displayName: "Demo", [field]: String(++reads) }) });
    await page.trigger("signal-details");
    assert.equal(reads, 2);
    assert.equal(sent, 0);
  }
});

test("withdrawing consent during either snapshot prevents a signal", async () => {
  for (const withdrawAt of [1, 2]) {
    let reads = 0, sent = 0;
    const page = browserPage({ signals: { signalAllAcceptedCredentials() { sent++; } },
      read: () => {
        if (++reads === withdrawAt) page.element("signal-opt-in").checked = false;
        return snapshot;
      } });
    await page.trigger("signal-list");
    assert.equal(reads, withdrawAt);
    assert.equal(sent, 0);
  }
});

test("a change in another tab during removal cancels the pending browser update", async () => {
  let sent = 0, reads = 0;
  const page = browserPage({ signals: { signalUnknownCredential() { sent++; } }, onRemoval: () => page.invalidate(),
    read: () => { reads++; return { ...snapshot, removed: "AQID" }; } });
  assert.deepEqual(await page.removeCredential(true), { removed: true, status: "Passkey removed." });
  assert.equal(reads, 0);
  assert.equal(sent, 0);
});

test("an HTTP success without confirmed removal cannot start a browser update", async () => {
  let reads = 0, sent = 0;
  const page = browserPage({ removalText: "Credential not found.", signals: { signalUnknownCredential() { sent++; } },
    read: () => { reads++; return { ...snapshot, removed: "AQID" }; } });
  await page.removeCredential(true);
  assert.equal(reads, 0);
  assert.equal(sent, 0);
});

test("accepted credentials come from the complete authenticated snapshot, independent of displayed metadata", async () => {
  const sent = [];
  const page = browserPage({ signals: {
    signalAllAcceptedCredentials(value) { sent.push(copy(value)); },
    signalUnknownCredential() { sent.push("wrong"); }
  }, read: async () => ({ ...snapshot, removed: "AQID" }), credentials: [credential("AQID", { metadataAvailable: false })] });
  await page.trigger("signal-list");
  const expected = { rpId: context.rp, userId: context.handle, allAcceptedCredentialIds: snapshot.credentialIds };
  assert.deepEqual(sent, [expected]);
  assert.deepEqual(await page.removeCredential(), { removed: true, status: "Passkey removed." });
  assert.deepEqual(sent, [expected, expected]);
});

test("name and display name come only from a current profile review", async () => {
  const sent = [];
  const page = browserPage({ signals: { signalCurrentUserDetails(value) { sent.push(copy(value)); } },
    read: async () => ({ ...snapshot, name: "demo-account", displayName: "Demo Account" }) });
  await page.trigger("signal-details");
  assert.deepEqual(sent, [{ rpId: context.rp, userId: context.handle, name: "demo-account", displayName: "Demo Account" }]);
});

test("a single deletion requires the exact confirmed ID and no complete-list feature", async () => {
  const sent = [];
  for (const removed of ["AQID", "BAUG", undefined]) for (const uncertain of [true, false]) {
    const page = browserPage({ uncertain, signals: { signalUnknownCredential(value) { sent.push(copy(value)); } },
      read: async () => ({ ...snapshot, removed }) });
    await page.trigger("signal-list");
    await page.removeCredential(true);
  }
  assert.deepEqual(sent, [{ rpId: context.rp, credentialId: "AQID" }]);
});

test("unavailable, incomplete, empty, duplicate, malformed and changed snapshots never reach a provider", async () => {
  const sent = [];
  for (const changed of [null, { complete: false }, { count: 3 }, { credentialIds: [], count: 0 },
    { credentialIds: ["AQID", "AQID"] }, { credentialIds: ["AQID=", "BAUG"] }, { context: "other" },
    { userId: "BAUG" }, { revision: "9" }, { generation: "b" }, { rpId: "other.example" }]) {
    let reads = 0;
    const page = browserPage({ signals: { signalAllAcceptedCredentials() { sent.push("wrong"); } },
      read: async () => {
        if (!changed) throw new Error("outage");
        return reads++ === 0 ? snapshot : { ...snapshot, ...changed };
      } });
    await page.trigger("signal-list");
  }
  assert.deepEqual(sent, []);
});

test("logout, registration, another tab and a later review invalidate pending work", async () => {
  for (const change of ["logout", "register", "tab", "signal-list"]) {
    let release, sent = 0, reads = 0;
    const page = browserPage({ signals: { signalAllAcceptedCredentials() { sent++; } },
      read: () => ++reads === 2 ? new Promise((resolve) => { release = resolve; }) : snapshot });
    const pending = page.trigger("signal-list");
    await page.settled();
    if (change === "tab") page.invalidate();
    else await page.trigger(change);
    release(snapshot);
    await pending;
    assert.equal(sent, change === "signal-list" ? 1 : 0);
  }
});

test("optional method failures and absence never override a confirmed removal", async () => {
  for (const method of [undefined, () => { throw new Error("unsupported"); }, async () => { throw new Error("missing"); }]) {
    const page = browserPage({ signals: { signalAllAcceptedCredentials: method }, read: () => ({ ...snapshot, removed: "AQID" }) });
    assert.deepEqual(await page.removeCredential(true), { removed: true, status: "Passkey removed." });
  }
});

test("two complete matching empty snapshots still cannot clear accepted credentials", async () => {
  let reads = 0;
  const sent = [];
  const page = browserPage({
    signals: { signalAllAcceptedCredentials(value) { sent.push(value); } },
    read: () => { reads++; return { ...snapshot, count: 0, credentialIds: [] }; }
  });
  await page.trigger("signal-list");
  assert.equal(reads, 2);
  assert.deepEqual(sent, []);
});
