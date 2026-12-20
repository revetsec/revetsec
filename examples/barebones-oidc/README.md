# Barebones OIDC

Use JDK 21 or newer for this Soklet application. Revetsec core retains Java 17 compatibility.

Build with [the Maven build](../README.md#build-with-maven), then configure trusted process values:

```sh
export APP_ORIGIN=https://localhost:8445
export APP_UPSTREAM_PORT=8082
export OIDC_ISSUER=https://localhost:9443
export OIDC_CLIENT_ID=revetsec-test-client
export OIDC_CLIENT_SECRET=test-only-client-secret-not-a-real-secret
export OIDC_RESPONSE_MODE=query
```

The node preset also supports `OIDC_RESPONSE_MODE=form_post`. Each setting below
defaults to the issuer's origin. Supply exact HTTPS origins with
lowercase hostnames and no path, trailing slash or explicit default port.

- Set `OIDC_AUTHORIZATION_ORIGINS` to the space-separated origins the browser may visit
  through the sign-in form's redirect chain. Include the discovered authorization
  endpoint's origin and any provider origins to which it immediately redirects.
- Set `OIDC_FORM_POST_ORIGIN` to the single origin that submits the callback form.
  This controls the accepted callback Origin header. The form callback also accepts
  `Origin: null`, which browsers send when the provider's page uses
  `Referrer-Policy: no-referrer`, Keycloak's default. State, the per-flow cookie, the
  nonce and the code exchange still bind the login to the browser that began it.

For example, a service can send the browser to `https://authorize.example.com`
and accept a callback from `https://login.example.com`. The issuer still
identifies the provider for discovery and ID-token validation.

Configure the [HTTPS edge](../../interop/local-https/README.md) for localhost:8445 to proxy 127.0.0.1:8082 with the external Host preserved, then launch the application with the scoped provider truststore described in the parent README:

```sh
java -Djavax.net.ssl.trustStore=/private/tls/java-trust.p12 \
  -Djavax.net.ssl.trustStorePassword=changeit \
  -jar examples/barebones-oidc/target/revetsec-barebones-oidc-1.0.0.jar
```

The callback is exactly `https://localhost:8445/callback`. A public client omits `OIDC_CLIENT_SECRET`; its registration must use `token_endpoint_auth_method=none`. Every sign-in sends a fresh S256 PKCE challenge. Configure the provider to enforce it: the application does not require the provider's metadata to advertise PKCE, because several large providers omit that field.

The application uses `OidcClient` and the thin Soklet callback/redirect helpers. It owns bounded atomic pending transactions and bounded expiring sessions, source/browser binding, rotating `__Host-` cookies, CSRF, the exact Host and the [browser request-origin policy](../../docs/browser-request-origin-policy.md). Replay against its atomic pending store rejects locally before another code POST. The checked identity is pseudonymized with a fresh per-process HMAC key. Tokens, cookies and raw claims are never rendered or logged.

All listener addresses are explicit IPv4 loopback. Only trusted startup configuration supplies the issuer, callback and origin. The tests drive the routes with the fake provider of the [test kit](../../testkit/README.md), so each login goes through the real client. They cover query and form_post, a wrong issuer, audience, nonce or expiry, a cancelled login, binding and raw-input rejection, concurrent completion, session rotation, caps and provider failures. This is application example code; it does not add session storage or authorization policy to core.

A user who presses Back at the provider, or closes its page, can sign in again at once. The new sign-in replaces the earlier one and clears its cookie. If the replaced attempt's callback arrives later, it returns HTTP 400 before any provider call, and the new sign-in stays usable: each attempt has its own binding cookie. Only while a callback is completing does a second sign-in from the same browser session return HTTP 409. A pending-store outage during callback completion clears that attempt’s cookie and returns HTTP 503. Start a new sign-in when the store is available.

## Browser session admission

Anonymous home, unknown-route and callback reads do not allocate sessions or set a session cookie. The home page offers Start local session; an explicit same-origin `POST /session` with the fixed `begin=1` form creates a session and redirects home. The POST requires the exact Host, an origin the policy admits and one form Content-Type, and refuses query parameters, discarded/oversized input and extra form fields. Its pages send `Referrer-Policy: no-referrer`, so browsers send `Origin: null` on these form POSTs and admission relies on `Sec-Fetch-Site: same-origin`; browsers without Fetch Metadata, such as Safari before 16.4 and Firefox before 90, are refused. It does not begin authentication. Sign-in and sign-out retain their session-bound CSRF checks.

The launcher selects 128 sessions (constructor range 1–1024) plus a 262,144-byte content charge: 512 bytes per session plus the checked identity's UTF-8 bytes. Admission rejects with a fixed 503 at either cap and never evicts live sessions. Sessions expire absolutely thirty minutes after creation or successful authentication rotation; reads and bootstrap reuse do not renew them. Request-time cleanup releases session charges and pending bindings, and clock regression expires affected sessions. Reads still work at capacity. Deliberate bootstrap traffic can exhaust this local allowance; a deployment supplies trusted edge admission and rate limits.
