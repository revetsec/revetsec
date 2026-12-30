# OIDC request preferences and flow assurance

Use `OidcClient.Builder.requiredAcrValues(Set<String>)` for the complete local acceptance set and `acrPreferences(List<String>)` for ordered `acr_values` request preferences. `OidcAuthenticationOptions.Builder` offers the same complete per-login overrides. Preference values are distinct, nonempty visible-ASCII strings. They preserve order and are copied; a preference does not establish assurance or require the provider to return that claim.

```java
OidcAuthenticationOptions options = OidcAuthenticationOptions.builder()
    .acrPreferences(List.of("urn:example:phishing-resistant", "urn:example:mfa"))
    .requiredAcrValues(Set.of("urn:example:phishing-resistant", "urn:example:mfa"))
    .build();
```

The strings are examples; select values from the application's actual provider registration and assurance policy. Request preferences have the ordered semantics in [OIDC Core 3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest). Local acceptance is an additional library policy: a nonempty required set refuses a missing or unlisted ID-token `acr`. A preference-only request imposes no such requirement.

Null preference configuration restores inheritance/default derivation. An explicit empty per-login list omits `acr_values` while preserving the effective acceptance set. With no explicit preference list, the effective acceptance set is emitted in lexical order for deterministic output; that set expresses no caller-supplied priority. A per-login empty required set intentionally removes the client's default ACR acceptance requirement. Set both overrides when a different request preference and acceptance policy are needed for one flow.

## Provider-hosted signup

Use `OidcAuthenticationOptions.builder().prompt("create").build()` for a **Sign up** action. The client checks the provider’s `prompt_values_supported` metadata before sending a pushed authorization request or returning the browser redirect. With explicit provider metadata, supply the provider’s advertised set through `promptValuesSupported(...)`. Discovery treats a malformed prompt advertisement as unavailable. When signup capability is missing, `beginAuthenticationResult(options)` returns `AuthorizationStartResult.Rejected` with reason `PROMPT_UNSUPPORTED`. Ordinary Core prompts such as `login` continue to work with providers that omit or incompletely advertise their prompt values.

Request `create` alone for the broadest interoperability. When combining it with other prompts, the provider must advertise every requested value. Complete the callback through the same ID-token validation and account lookup as a regular login. A provider can return an existing identity from its registration screen. [Initiating User Registration via OpenID Connect](https://openid.net/specs/openid-connect-prompt-create-1_0.html)

On a bound cancellation or other authorization error, `OidcAuthenticationResult.Denied` and `RejectedAuthorizationError` expose `getApplicationData()` from the original login. This lets the application return to its saved screen after signup or login is canceled. Validate any saved navigation target against the application’s allowed routes.

## Preserve the login policy through refresh

A genuine successful login records its effective required set in `OidcAuthentication.getSessionReference()`. `getRequiredAcrValues()` returns the immutable saved policy, including an intentional empty set. Every returned refresh ID token is validated against it, even when a new client instance has different login defaults. A refresh without an ID token supplies no new identity or assurance and retains the original reference. Refresh does not establish a new authentication event or reapply the original login authentication-age window; the application owns current session age and authorization. An ID token from a refresh may carry the original `auth_time` or a later one, and is refused if its `auth_time` is earlier or if the original had none. Keycloak, for example, sends a later one after the user signs in again in another application of the same provider session. A later value is not proof of a step-up in this application, and the original reference keeps its own value: to require a recent sign-in, begin a new authentication with `OidcAuthenticationOptions.Builder.maxAge(...)`. [OIDC Core 12.2](https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse) specifies original-event continuity.

Changing defaults affects new logins. If a policy change must invalidate earlier sessions, apply an explicit application session-generation/fence policy and require authentication again. Do not infer a stronger authentication from a new token, preference order or successful refresh.

## Version-2 storage migration

A session reference containing a signed nonce has exactly `v`, `client_id`, `claims`, `nonce_digest` and `required_acr_values`, with `v=2`. The required set is a sorted unique string array. Existing complete 64 KiB UTF-8 limits, trusted-storage obligations and authenticated sealer type/context still apply. The policy participates in original-reference comparison; it is comparison data, never proof of identity.

When a device authentication supplies no nonce, its reference uses `v=3` and omits `nonce_digest`. All other fields and storage limits are the same. A refreshed ID token carrying a nonce must match one recorded in the original reference.

Version 1 does not record the original per-flow acceptance set. Parsing refuses it, including old sealed references and references embedded in old logout hints. Before deploying this format, clear those stored references/hints and require authentication again. There is no automatic inference from new defaults or an observed ACR, format rewrite or reseal upgrade. Do not use parse-only data to create identity, a local session or a logout hint. Protect plaintext reference storage's integrity, confidentiality and access, or use the typed authenticated sealing API.

## Compose revocation deliberately

Token revocation uses a separately configured `OAuthClient.revokeResult`, with the same trusted issuer, client registration and selected client authentication. The application chooses the actual refresh/access credential and token-type hint, and handles the explicit result or infrastructure exception. A successful revocation response may also mean the token was already unknown; it does not prove local sessions or every provider session ended.

Local session invalidation, token revocation and [RP-initiated logout](oidc-logout.md) are separate application decisions. Bound them under the application's budget, close local authority as required, and never automatically retry an uncertain credential-bearing endpoint call or restore a closed session because a provider step failed. This release adds no separate OIDC revocation facade.

## Require new evidence for one action

An API can attach `StepUpRequirements` to a Bearer or DPoP challenge when a valid user credential lacks sufficient authentication. Match advertised requirements to trusted local policy before starting an interactive login. Bind its state, browser, account, authentication event and exact new credential to a single confirmation. Check age and context again at action time. A refresh cannot stand in for authentication. See [the action example](../examples/authentication-step-up/README.md). The self-issued OAuth playground does not establish this evidence and returns no authentication step-up challenge.
