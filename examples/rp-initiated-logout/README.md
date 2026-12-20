# Local-first RP-Initiated Logout

This unpublished Java 17 recipe composes an existing authenticated application session with the public OIDC logout API. It creates no identity, account, login flow or general session service. Configure one trusted HTTPS origin, a client using that origin's `/logout/callback`, a client `totalDeadline` of at most three seconds, a confidential, integrity-protected atomic pending store and a [`StateSealer`](../../docs/sealing-key-lifecycle.md). The handler keeps one original four-second application budget and admits at most eight concurrent operations without a work queue. An injected synchronous application/provider callback can overrun; late results are withheld, and the transport/edge needs its own deadlines.

`Sessions.closeAuthorized(sessionCookie, csrf, remaining)` is an application security boundary. Under one lock or transaction it checks the *current stored session's* CSRF and closes that exact session before returning `Detached(originalReference, retainedHint)`. Return `Denied` only when authorization failed before any close. Return `Unavailable` for an uncertain outcome; null or a thrown failure also means a close may have occurred. The handler never retries, reattaches, rolls back, creates a session or claims confirmed authorization for an uncertain close. Obtain the hint explicitly after genuine completed authentication using the same configured client; retain it with the original comparison-only reference in protected server storage. Current account/tenant authorization and login admission remain the existing application's responsibility.

The fixed `/logout` route accepts a same-origin POST with an origin admitted by the [browser request-origin policy](../../docs/browser-request-origin-policy.md), one canonical 32-byte Base64URL `__Host-app-session` cookie, one CSRF value, no query, no Authorization header and a complete bounded body. An ordinary HTML form can start it without any script:

```html
<form method="post" action="/logout">
  <input type="hidden" name="csrf" value="...the session's CSRF value...">
  <button type="submit">Sign out</button>
</form>
```

The form body holds that one field and nothing else, with one `application/x-www-form-urlencoded` Content-Type. A script can instead send an empty body and one `X-CSRF-Token` header. A request that carries both must carry the same value twice; different values are refused.

`Sessions.closeAuthorized` atomically verifies the CSRF's stored session binding before any close or provider work. Never accept transport trust from forwarding headers. Preserve raw header/cookie multiplicity and complete-body/discard status. The common handler caps inputs at 32 headers, 8 KiB of header text, a separate 16 KiB of Cookie text and a 4 KiB body; the callback requires an empty body. Other applications on the same host can set cookies whose names and values you do not control, such as the JSON in Google's `g_state`. The handler ignores them. Its own cookie must appear exactly once and match its exact format. Cookies use Secure, HttpOnly, Path=/ and SameSite=Lax, with no Domain.

After a confirmed local close, the handler prepares the core logout request, creates a fresh independent browser binding and saves pending state once with the shrinking application budget. Only SAVED permits browser delivery. Unavailable, refused, late, null or uncertain operations never restore the local session or permit automatic retry. Possible-close failures expire the relevant old application cookie; they do not claim that the close was confirmed. A pending row saved before a final output failure may remain until its bounded expiry, without issuing its browser binding.

The handler keeps no state of its own between the logout request and the return. The browser receives its binding only inside the `__Host-rp-logout` cookie, sealed for that cookie name and the pending lifetime. The return opens the cookie, recovers the binding and lets the pending store consume the matching record once. An altered, expired or foreign cookie never reaches the store. Give every application node the same pending store and a sealer that holds the same keys; any node can then handle the return, including after a restart. During a key rotation, keep the previous key as a verification key until the pending lifetime has passed. Load the sealing keys from your secret manager.

Trusted startup chooses `Delivery.FORM_POST` (recommended) or `GET_REDIRECT`. Form delivery uses escaped hidden fields, a fixed trusted action, no script, restrictive CSP, no-store and no-referrer; the user presses the provider continuation button after local sign-out.

Chromium applies `form-action` to every redirect that follows the submitted form, including the return to your application. The page therefore permits your own origin and the provider's end-session origin. If the provider sends the browser through another host on its way back, such as a separate sign-in or federation host, list that HTTPS origin at startup:

```java
var configuration = new LocalFirstLogout.Configuration(
  URI.create("https://app.example.com"),
  LocalFirstLogout.Delivery.FORM_POST,
  Set.of(URI.create("https://login.provider.example")));
```

The handler never takes such an origin from a request. Without the entry, Chromium stops on the sign-out page and reports a `form-action` violation in its console.

Explicit response bodies or Location headers contain the retained ID-token credential and must never be logged. GET delivery refuses a redirect URI over 4096 ASCII bytes instead of switching modes or raising carrier limits. This bound is not a browser/provider interoperability qualification.

`GET /logout/callback` passes only the bounded raw state query and the browser binding from the sealed cookie into the core return API. Clear that pending cookie on every callback delivered to the handler, including carrier rejection and exceptions. A parser or transport failure before a callback reaches the application may prevent any cookie-clearing response; it does not create correlation or restore a local session. The return never clears a newer application-session cookie, creates a session, discovers metadata, fetches keys, verifies a new ID token or contacts the logout endpoint. Returned means correlation only, not proof of provider-session termination. The callback URI comes from fixed trusted routing, never request headers.

The test fixture will use a bounded atomic session map populated only after genuine synthetic OIDC authentication; no fixture-only login/control route belongs in the production handler. Process-local session and pending stores do not qualify a durable multi-node deployment. Real Soklet and paired Servlet carrier checks, an authenticated HTTPS/query-rejection edge, real browsers/providers, independent qualification and final source/artifact joins are separate gates.
