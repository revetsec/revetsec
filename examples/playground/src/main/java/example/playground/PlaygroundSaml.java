/*
 * Copyright 2026 Revetware LLC.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package example.playground;

import com.revetsec.BrowserRequestOriginPolicy;
import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.json.JsonObject;
import com.revetsec.saml.*;
import com.revetsec.soklet.SokletOAuth;
import com.revetsec.soklet.SokletSaml;
import com.revetsec.soklet.SokletRequestResult;
import com.soklet.Request;
import com.soklet.HttpMethod;
import com.soklet.MarshaledResponse;
import com.soklet.MarshaledResponseBody;
import com.soklet.Response;
import com.soklet.ResponseCookie;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/** One trusted, local SAML connection; the app owns accounts, sessions, and browser state. */
final class PlaygroundSaml {
    private static final String LOGIN_COOKIE_PREFIX = "__Host-RevetsecSamlPending-";
    static final String LOGOUT_BINDING_PREFIX = "__Host-RevetsecSamlLogoutBinding-";
    static final String LOGOUT_COOKIE_PREFIX = "__Host-RevetsecSamlLogout-";
    private final BrowserSessions sessions;
    private final SafeViews views;
    private final SamlServiceProvider sp;
    private final SamlIdentityProvider idp;
    private final StateSealer sealer;
    private final URI origin;
    private final URI idpOrigin;
    private final Clock clock;
    private final String metadataXml;
    private final boolean postLogout;
    private final @Nullable URI redirectLogoutOrigin;
    private final @Nullable URI postLogoutOrigin;
    private final Map<@NonNull String, @NonNull String> accounts = new LinkedHashMap<>();

    private PlaygroundSaml(@NonNull BrowserSessions sessions, @NonNull SafeViews views,
            @NonNull SamlServiceProvider sp, @NonNull SamlIdentityProvider idp,
            @NonNull StateSealer sealer, @NonNull URI origin, @NonNull URI idpOrigin,
            @NonNull Clock clock, @NonNull String metadataXml, boolean postLogout,
            @Nullable URI redirectLogoutOrigin, @Nullable URI postLogoutOrigin) {
        this.sessions = sessions; this.views = views; this.sp = sp; this.idp = idp;
        this.sealer = sealer; this.origin = origin; this.idpOrigin = idpOrigin;
        this.clock = clock; this.metadataXml = metadataXml; this.postLogout = postLogout;
        this.redirectLogoutOrigin = redirectLogoutOrigin; this.postLogoutOrigin = postLogoutOrigin;
    }

    static @Nullable PlaygroundSaml fromEnvironment(@NonNull Map<@NonNull String, @NonNull String> env,
            @NonNull PlaygroundConfig config, @NonNull BrowserSessions sessions,
            @NonNull SafeViews views, @NonNull Clock clock) {
        String metadataPath = env.get("PLAYGROUND_SAML_METADATA_FILE");
        if (metadataPath == null) return null;
        String entityId = required(env, "PLAYGROUND_SAML_IDP_ENTITY_ID");
        String connectionId = required(env, "PLAYGROUND_SAML_CONNECTION_ID");
        Instant acquiredAt;
        try {
            acquiredAt = Instant.parse(required(env, "PLAYGROUND_SAML_METADATA_ACQUIRED_AT"));
        } catch (java.time.format.DateTimeParseException malformed) {
            throw new IllegalArgumentException("Invalid SAML metadata acquisition timestamp.");
        }
        byte[] metadataBytes = readFile(metadataPath, 262_144);
        SamlIdentityProviderMetadataResult metadataResult = SamlIdentityProviderMetadata.fromXmlResult(
                metadataBytes, entityId, clock);
        if (!(metadataResult instanceof SamlIdentityProviderMetadataResult.Parsed parsed))
            throw new IllegalArgumentException("SAML metadata was rejected or unavailable.");
        SamlIdentityProviderMetadata metadata = parsed.getMetadata();
        SamlIdentityProviderRollover rollover = SamlIdentityProviderRollover.fromConnection(
                connectionId, entityId, Duration.ofDays(1), clock);
        if (rollover.replaceApprovedMetadata(metadata, acquiredAt) != SamlIdentityProviderRollover.Update.INSTALLED)
            throw new IllegalArgumentException("SAML metadata could not be installed.");
        SamlIdentityProvider idp = rollover.getCurrent().orElseThrow(
                () -> new IllegalArgumentException("SAML metadata is unavailable."));
        URI sso = metadata.getRedirectSingleSignOnService().orElseThrow(
                () -> new IllegalArgumentException("SAML IdP Redirect SSO is required."));
        URI idpOrigin = BrowserRequestOriginPolicy.originForEndpoint(sso);
        String logoutBinding = env.getOrDefault("PLAYGROUND_SAML_LOGOUT_BINDING", "redirect");
        if (!Set.of("redirect", "post").contains(logoutBinding))
            throw new IllegalArgumentException("SAML logout binding must be redirect or post.");
        boolean postLogout = logoutBinding.equals("post");
        URI redirectLogoutOrigin = metadata.getRedirectSingleLogoutService()
                .map(BrowserRequestOriginPolicy::originForEndpoint).orElse(null);
        URI postLogoutOrigin = metadata.getPostSingleLogoutService()
                .map(BrowserRequestOriginPolicy::originForEndpoint).orElse(null);
        if (!postLogout && redirectLogoutOrigin == null)
            throw new IllegalArgumentException("SAML IdP Redirect logout is required.");
        if (postLogout && postLogoutOrigin == null)
            throw new IllegalArgumentException("SAML IdP POST logout is required.");

        SamlCredential signing = credential(env, "PLAYGROUND_SAML_SIGNING_KEY_FILE",
                "PLAYGROUND_SAML_SIGNING_CERT_FILE");
        String decryptionKey = env.get("PLAYGROUND_SAML_DECRYPTION_KEY_FILE");
        String decryptionCertificate = env.get("PLAYGROUND_SAML_DECRYPTION_CERT_FILE");
        if ((decryptionKey == null) != (decryptionCertificate == null))
            throw new IllegalArgumentException("SAML decryption key and certificate must be paired.");
        List<SamlCredential> decryption = decryptionKey == null ? List.of() : List.of(SamlCredential.fromPem(
                new String(readFile(decryptionKey, 8192), StandardCharsets.UTF_8),
                new String(readFile(decryptionCertificate, 8192), StandardCharsets.UTF_8)));
        SamlServiceProvider sp = SamlServiceProvider.withEntityId(config.origin.resolve("/saml/metadata").toString())
                .assertionConsumerServiceUrl(config.origin.resolve("/saml/acs"))
                .singleLogoutServiceUrl(redirectLogoutOrigin != null ? config.origin.resolve("/saml/slo") : null)
                .postSingleLogoutServiceUrl(postLogout ? config.origin.resolve("/saml/slo") : null)
                .signingCredential(signing).decryptionCredentials(decryption)
                .replayCache(InMemorySamlReplayCache.fromLimit(clock, 1024)).clock(clock).build();
        SamlServiceProviderMetadataResult generated = SamlServiceProviderMetadata.fromServiceProviderResult(sp);
        if (!(generated instanceof SamlServiceProviderMetadataResult.Generated ready))
            throw new IllegalArgumentException("SAML SP metadata is unavailable.");
        StateSealer sealer = StateSealer.withActiveKey(SealingKey.fromBase64("playground-saml-run",
                Base64.getEncoder().encodeToString(LocalSecrets.randomBytes()))).clock(clock).build();
        return new PlaygroundSaml(sessions, views, sp, idp, sealer, config.origin, idpOrigin,
                clock, ready.getXml(), postLogout, redirectLogoutOrigin, postLogoutOrigin);
    }

    private static @NonNull String required(@NonNull Map<@NonNull String, @NonNull String> env,
            @NonNull String name) {
        String value = env.get(name);
        if (value == null || value.isBlank() || value.length() > 512)
            throw new IllegalArgumentException("SAML configuration is incomplete.");
        return value;
    }

    private static byte @NonNull [] readFile(@NonNull String name, int maximum) {
        try {
            Path path = Path.of(name);
            if (!path.isAbsolute() || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
                    || Files.size(path) > maximum) throw new IllegalArgumentException("SAML file is invalid.");
            try (var stream = Files.newInputStream(path)) {
                byte[] bytes = stream.readNBytes(maximum + 1);
                if (bytes.length == 0 || bytes.length > maximum)
                    throw new IllegalArgumentException("SAML file is invalid.");
                return bytes;
            }
        } catch (IOException failure) { throw new IllegalArgumentException("SAML file is unavailable."); }
    }

    private static @NonNull SamlCredential credential(@NonNull Map<@NonNull String, @NonNull String> env,
            @NonNull String keyName, @NonNull String certificateName) {
        return SamlCredential.fromPem(
                new String(readFile(required(env, keyName), 8192), StandardCharsets.UTF_8),
                new String(readFile(required(env, certificateName), 8192), StandardCharsets.UTF_8));
    }

    @NonNull String connectionId() { return idp.getConnectionId(); }
    @NonNull URI logoutOrigin() {
        return java.util.Objects.requireNonNull(postLogout ? postLogoutOrigin : redirectLogoutOrigin);
    }
    @NonNull URI identityProviderOrigin() { return idpOrigin; }

    @NonNull Response metadata(@NonNull Request request) {
        if (!trustedHost(request)) return PlaygroundResources.fixed(403, "Request denied.");
        return Response.withStatusCode(200).body(metadataXml).headers(Map.of(
                "Content-Type", List.of("application/samlmetadata+xml; charset=UTF-8"),
                "Cache-Control", List.of("no-store"), "Referrer-Policy", List.of("no-referrer"),
                "X-Content-Type-Options", List.of("nosniff"))).build();
    }

    @NonNull Response begin(BrowserSessions.@NonNull Session session) {
        synchronized (session) {
            if (session.samlLogout != null)
                return PlaygroundResources.fixed(409, "SAML logout is in progress.");
            // A callback holds this monitor until it finishes, so a flow found here is one the user left unfinished.
            Flow earlier = session.samlFlow;
            SamlAuthenticationRequestResult result = sp.beginAuthenticationResult(idp);
            if (result instanceof SamlAuthenticationRequestResult.Unavailable)
                return PlaygroundResources.fixed(503, "SAML login unavailable.");
            if (!(result instanceof SamlAuthenticationRequestResult.Prepared prepared))
                return PlaygroundResources.fixed(400, "SAML login configuration rejected.");
            String context = context(session, "login");
            PendingSamlAuthentication pending = prepared.getPendingAuthentication();
            String sealed = pending.toSealedForm(sealer, context);
            if (sealed.length() > 3800) return PlaygroundResources.fixed(503, "SAML pending state unavailable.");
            Instant expires = pending.getExpiresAt();
            Flow flow = new Flow(pending.getRelayStateHandle(), sealed, context, expires);
            long cookieSeconds = BrowserSessions.remainingCookieSeconds(clock.instant(), expires);
            if (cookieSeconds < 1) return PlaygroundResources.fixed(400, "SAML login expired or browser session unavailable.");
            ResponseCookie flowCookie = cookie(flow.cookieName, sealed, cookieSeconds);
            Response response = SokletSaml.authenticationRedirect(prepared,
                    earlier == null ? Set.of(flowCookie) : Set.of(flowCookie, clear(earlier.cookieName)));
            if (!sessions.saveSamlFlow(session, flow))
                return PlaygroundResources.fixed(400, "SAML login expired or browser session unavailable.");
            return response;
        }
    }

    @NonNull Response callback(@NonNull Request request) {
        if (!trustedCallback(request, true, null)) return PlaygroundResources.fixed(403, "Request denied.");
        BrowserSessions.Session session = sessions.find(request).orElse(null);
        if (session == null) return PlaygroundResources.fixed(400, "Browser binding is required.");
        synchronized (session) {
            Flow flow = session.samlFlow;
            if (flow == null) return PlaygroundResources.fixed(400, "SAML pending state is unavailable.");
            if (!sameCookie(request, flow.cookieName, flow.sealed))
                return PlaygroundResources.fixed(400, "SAML browser binding rejected.");
            var read = SokletSaml.postBindingResultFor(request);
            if (!(read instanceof SokletRequestResult.Completed<SamlPostBindingParseResult> completed))
                return PlaygroundResources.fixed(413, "SAML request body exceeds the limit.");
            if (!(completed.getResult() instanceof SamlPostBindingParseResult.Parsed post)
                    || post.getMessage().getRelayState().filter(flow.relayState::equals).isEmpty())
                return PlaygroundResources.fixed(400, "SAML POST rejected.");
            // A delayed response from another tab must never consume the current login attempt.
            try {
                return completeCallback(post.getMessage(), session, flow);
            } finally {
                session.samlFlow = null;
            }
        }
    }

    private @NonNull Response completeCallback(@NonNull SamlPostBindingMessage message, BrowserSessions.@NonNull Session session,
            @NonNull Flow flow) {
        ResponseCookie clear = clear(flow.cookieName);
        if (!clock.instant().isBefore(flow.expires))
            return failed(400, "SAML browser binding rejected.", clear);
        SamlAuthenticationResult result = sp.completeAuthenticationResult(message,
                PendingSamlAuthenticationSource.fromSealedForm(flow.sealed, sealer, flow.context), idp);
        if (result instanceof SamlAuthenticationResult.Unavailable
                || result instanceof SamlAuthenticationResult.Indeterminate)
            return failed(503, "SAML login unavailable.", clear);
        if (!(result instanceof SamlAuthenticationResult.Succeeded success))
            return failed(400, "SAML authentication rejected.", clear);
        SamlAuthentication authentication = success.getAuthentication();
        SamlSubjectKey subject = authentication.getSubjectKey().orElse(null);
        if (subject == null) return failed(400, "Stable SAML subject required.", clear);
        String account = account(idp.getConnectionId(), subject);
        if (account == null) return failed(503, "Local account directory is full.", clear);
        JsonObject identity = JsonObject.builder().put("method", "SAML")
                .put("connection", idp.getConnectionId())
                .put("account", views.partition(idp.getConnectionId(), account, "local"))
                .put("validation", "Checked SAML authentication").build();
        try {
            ResponseCookie browserCookie = sessions.rotateSaml(session, flow, identity, authentication.getSessionReference());
            return SokletOAuth.redirect(origin.resolve("/"), Set.of(clear, browserCookie));
        } catch (IllegalStateException expired) {
            return failed(400, "Browser session expired.", clear);
        }
    }

    @NonNull Response beginLogout(BrowserSessions.@NonNull Session session) {
        // Claim currentness and close authority before waiting on a callback's session monitor.
        BrowserSessions.SamlClosure closed = sessions.closeSamlAuthority(session).orElse(null);
        if (closed == null) return PlaygroundResources.fixed(400, "No SAML session is active.");
        synchronized (session) {
            SamlSessionReference reference = closed.reference();
            Set<ResponseCookie> cookies = new LinkedHashSet<>();
            if (closed.loginCookie() != null) cookies.add(clear(closed.loginCookie()));
            if (closed.oidcCookie() != null) cookies.add(clear(closed.oidcCookie()));
            PendingSamlLogout pending; SamlPostForm postForm = null; URI redirect = null;
            if (postLogout) {
                SamlLogoutPostResult result = sp.beginPostLogoutResult(idp, reference);
                if (!(result instanceof SamlLogoutPostResult.Prepared prepared))
                    return localCloseFailure(session, result instanceof SamlLogoutPostResult.Unavailable ? 503 : 400, cookies);
                pending = prepared.getPendingLogout(); postForm = prepared.getPostForm();
            } else {
                SamlLogoutRedirectResult result = sp.beginLogoutResult(idp, reference);
                if (!(result instanceof SamlLogoutRedirectResult.Prepared prepared))
                    return localCloseFailure(session, result instanceof SamlLogoutRedirectResult.Unavailable ? 503 : 400, cookies);
                pending = prepared.getPendingLogout(); redirect = prepared.getRedirectUri();
            }
            String context = context(session, postLogout ? "logout-post" : "logout");
            String sealed = pending.toSealedForm(sealer, context);
            if (sealed.length() > 3800) return localCloseFailure(session, 503, cookies);
            Instant expires = pending.getExpiresAt();
            long cookieSeconds = BrowserSessions.remainingCookieSeconds(clock.instant(), expires);
            if (cookieSeconds < 1) return localCloseFailure(session, 503, cookies);
            String relay = pending.getRelayStateHandle();
            Set<ResponseCookie> delivery = new LinkedHashSet<>(cookies);
            delivery.add(cookie(LOGOUT_COOKIE_PREFIX + relay, sealed, cookieSeconds));
            delivery.add(cookie(LOGOUT_BINDING_PREFIX + relay, session.id, cookieSeconds));
            Response response = postForm != null ? postForm(postForm, delivery)
                    : SokletOAuth.redirect(java.util.Objects.requireNonNull(redirect), delivery);
            if (BrowserSessions.remainingCookieSeconds(clock.instant(), expires) < 1) return localCloseFailure(session, 503, cookies);
            if (!sessions.saveSamlLogout(session, closed.generation(), new LogoutFlow(relay, sealed, context, expires, postLogout)))
                return localCloseFailure(session, 503, cookies);
            return response;
        }
    }

    private @NonNull Response localCloseFailure(BrowserSessions.@NonNull Session session, int status, @NonNull Set<@NonNull ResponseCookie> cookies) {
        sessions.retireSamlLogout(session);
        return PlaygroundResources.fixed(status, "SAML logout unavailable.").copy().cookies(List.copyOf(cookies)).finish();
    }

    private static @NonNull Response postForm(@NonNull SamlPostForm form, @NonNull Set<@NonNull ResponseCookie> cookies) {
        String nonce = LocalSecrets.randomId();
        MarshaledResponse rendered = SokletSaml.postFormResponse(form, nonce);
        Map<String, List<String>> headers = new LinkedHashMap<>(rendered.getHeaders());
        URI action = form.getAction();
        URI origin = BrowserRequestOriginPolicy.originForEndpoint(action);
        headers.put("Content-Security-Policy", List.of("default-src 'none'; script-src 'nonce-" + nonce
                + "'; form-action " + origin + "; base-uri 'none'; frame-ancestors 'none'"));
        return Response.withStatusCode(rendered.getStatusCode()).headers(headers).cookies(List.copyOf(cookies))
                .body(((MarshaledResponseBody.Bytes) rendered.getBody().orElseThrow()).getBytes()).build();
    }

    @NonNull Response logoutCallback(@NonNull Request request) {
        boolean post = request.getHttpMethod() == HttpMethod.POST;
        if (post && !postLogout) return PlaygroundResources.fixed(405, "SAML POST logout is not configured.")
                .copy().headers(headers -> headers.put("Allow", List.of("GET"))).finish();
        if (!trustedCallback(request, post, post ? postLogoutOrigin : redirectLogoutOrigin)) return PlaygroundResources.fixed(403, "Request denied.");
        if (post) {
            var read = SokletSaml.postLogoutBindingResultFor(request);
            if (read instanceof SokletRequestResult.TooLarge<?>) return PlaygroundResources.fixed(413, "SAML logout input is too large.");
            if (!(read instanceof SokletRequestResult.Completed<SamlPostBindingParseResult> completed)) return PlaygroundResources.fixed(503, "SAML logout input unavailable.");
            SamlPostBindingParseResult parsedPost = completed.getResult();
            if (!(parsedPost instanceof SamlPostBindingParseResult.Parsed parsed)) return malformedLogout();
            SamlPostBindingMessage message = parsed.getMessage();
            if (message.getKind() == SamlPostBindingMessage.Kind.REQUEST) {
                SamlLogoutRequestResult result = sp.acceptLogoutRequestResult(message, idp);
                if (result instanceof SamlLogoutRequestResult.Unavailable || result instanceof SamlLogoutRequestResult.Indeterminate)
                    return PlaygroundResources.fixed(503, "SAML logout unavailable.");
                if (!(result instanceof SamlLogoutRequestResult.Accepted accepted)) return PlaygroundResources.fixed(400, "SAML logout request rejected.");
                sessions.endMatchingSamlSessions(accepted.getRequest());
                SamlLogoutResponsePostResult response = sp.respondToPostLogoutRequestResult(accepted.getRequest(), idp, SamlLogoutStatus.SUCCESS);
                return response instanceof SamlLogoutResponsePostResult.Prepared prepared ? postForm(prepared.getPostForm(), Set.of())
                        : PlaygroundResources.fixed(503, "SAML logout response unavailable.");
            }
            return completeLogout(request, null, message);
        }
        SamlRedirectBindingParseResult parsed = SokletSaml.redirectBindingResultFor(request);
        if (!(parsed instanceof SamlRedirectBindingParseResult.Parsed redirect)) return malformedLogout();
        SamlRedirectBindingMessage message = redirect.getMessage();
        if (message.getKind() == SamlRedirectBindingMessage.Kind.REQUEST) {
            SamlLogoutRequestResult result = sp.acceptLogoutRequestResult(message, idp);
            if (result instanceof SamlLogoutRequestResult.Unavailable
                    || result instanceof SamlLogoutRequestResult.Indeterminate)
                return PlaygroundResources.fixed(503, "SAML logout unavailable.");
            if (!(result instanceof SamlLogoutRequestResult.Accepted accepted))
                return PlaygroundResources.fixed(400, "SAML logout request rejected.");
            sessions.endMatchingSamlSessions(accepted.getRequest());
            SamlLogoutResponseRedirectResult response = sp.respondToLogoutRequestResult(
                    accepted.getRequest(), idp, SamlLogoutStatus.SUCCESS);
            if (response instanceof SamlLogoutResponseRedirectResult.Prepared prepared)
                return SokletSaml.logoutResponseRedirect(prepared, Set.of());
            return PlaygroundResources.fixed(503, "SAML logout response unavailable.");
        }
        return completeLogout(request, message, null);
    }

    private @NonNull Response malformedLogout() {
        sessions.cleanup();
        return PlaygroundResources.fixed(400, "SAML logout binding rejected.");
    }

    private static @NonNull Response clearLogoutCookies(@NonNull Response response, @NonNull String relay) {
        return response.copy().cookies(List.of(clear(LOGOUT_BINDING_PREFIX + relay), clear(LOGOUT_COOKIE_PREFIX + relay))).finish();
    }

    private @NonNull Response endLogout(BrowserSessions.@NonNull Session session, @NonNull LogoutFlow flow,
            @NonNull Response response) {
        sessions.retireSamlLogout(session);
        return clearLogoutCookies(response, flow.relayState);
    }

    private @NonNull Response completeLogout(@NonNull Request request, @Nullable SamlRedirectBindingMessage redirect,
            @Nullable SamlPostBindingMessage post) {
        String relay = (post != null ? post.getRelayState() : java.util.Objects.requireNonNull(redirect).getRelayState()).orElse(null);
        if (relay == null) return malformedLogout();
        BrowserSessions.Session session = sessions.findForSamlLogout(request, relay).orElse(null);
        if (session == null) {
            Response missing = PlaygroundResources.fixed(400, "SAML logout binding unavailable.");
            // A matching browser binding cookie identifies the expired or retired attempt to clear.
            return BrowserSessions.cookieValue(request, LOGOUT_BINDING_PREFIX + relay).isPresent()
                    ? clearLogoutCookies(missing, relay) : missing;
        }
        synchronized (session) {
            LogoutFlow flow = session.samlLogout;
            if (flow == null) return PlaygroundResources.fixed(400, "SAML logout binding unavailable.");
            if (!clock.instant().isBefore(flow.expires))
                return endLogout(session, flow, PlaygroundResources.fixed(400, "SAML logout pending state expired."));
            if (flow.post != (post != null)) return PlaygroundResources.fixed(400, "SAML logout binding rejected.");
            if (!sameCookie(request, LOGOUT_COOKIE_PREFIX + flow.relayState, flow.sealed))
                return PlaygroundResources.fixed(400, "SAML logout browser binding rejected.");
            PendingSamlLogoutSource source = PendingSamlLogoutSource.fromSealedForm(flow.sealed, sealer, flow.context);
            SamlLogoutResult result = post != null ? sp.completeLogoutResult(post, source, idp)
                    : sp.completeLogoutResult(java.util.Objects.requireNonNull(redirect), source, idp);
            if (!clock.instant().isBefore(flow.expires))
                return endLogout(session, flow, PlaygroundResources.fixed(400, "SAML logout pending state expired."));
            if (result instanceof SamlLogoutResult.Succeeded)
                return endLogout(session, flow, SokletOAuth.redirect(origin.resolve("/"), Set.of()));
            if (result instanceof SamlLogoutResult.StatusReceived)
                return endLogout(session, flow, PlaygroundResources.fixed(400, "SAML provider reported an unsuccessful logout."));
            if (result instanceof SamlLogoutResult.Unavailable || result instanceof SamlLogoutResult.Indeterminate)
                return PlaygroundResources.fixed(503, "SAML logout unavailable.");
            return PlaygroundResources.fixed(400, "SAML logout rejected.");
        }
    }

    private synchronized @Nullable String account(@NonNull String connectionId, @NonNull SamlSubjectKey subject) {
        String key = connectionId + '\0' + subject.toStableString();
        String existing = accounts.get(key);
        if (existing != null) return existing;
        if (accounts.size() >= 128) return null;
        String selected = LocalSecrets.randomId();
        accounts.put(key, selected);
        return selected;
    }

    private boolean trustedHost(@NonNull Request request) {
        List<String> hosts = PlaygroundAdmission.headerValues(request, "Host");
        return hosts.size() == 1 && hosts.get(0).equals(origin.getRawAuthority());
    }

    private boolean trustedCallback(@NonNull Request request, boolean opaquePostOrigin, @Nullable URI logoutOrigin) {
        if (!trustedHost(request)) return false;
        List<String> origins = PlaygroundAdmission.headerValues(request, "Origin");
        // SAML ACS and POST SLO are cross-site protocol endpoints, so the browser-origin policy does not apply.
        // Opaque Origin is auxiliary only for ACS or enabled POST-SLO. It grants no IdP trust:
        // signed SAML and saved browser pending state (returns) or full session matching remain mandatory.
        return origins.isEmpty() || origins.size() == 1 && (origins.get(0).equals(idpOrigin.toString())
                || origins.get(0).equals(origin.toString())
                || (logoutOrigin != null && origins.get(0).equals(logoutOrigin.toString()))
                || (opaquePostOrigin && origins.get(0).equals("null")));
    }

    private static @NonNull String context(BrowserSessions.@NonNull Session session, @NonNull String kind) {
        return "playground-saml:" + kind + ':' + session.binding.toSecretString();
    }

    private boolean sameCookie(@NonNull Request request, @NonNull String name, @NonNull String expected) {
        String actual = BrowserSessions.cookieValue(request, name).orElse("");
        return actual.length() == expected.length() && MessageDigest.isEqual(
                actual.getBytes(StandardCharsets.US_ASCII), expected.getBytes(StandardCharsets.US_ASCII));
    }

    private static @NonNull ResponseCookie cookie(@NonNull String name, @NonNull String value, long seconds) {
        return ResponseCookie.with(name, value).path("/").secure(true).httpOnly(true)
                .sameSite(ResponseCookie.SameSite.NONE).maxAge(Duration.ofSeconds(seconds)).build();
    }

    private static @NonNull ResponseCookie clear(@NonNull String name) {
        return cookie(name, "", 0);
    }

    private static @NonNull Response failed(int status, @NonNull String message,
            @NonNull ResponseCookie clear) {
        return PlaygroundResources.fixed(status, message).copy().cookies(List.of(clear)).finish();
    }

    static final class Flow {
        // Accessed under the BrowserSessions store monitor until this attempt ends.
        final Set<String> logoutSelectors = new HashSet<>();
        final String relayState;
        final String cookieName;
        final String sealed;
        final String context;
        final Instant expires;
        Flow(@NonNull String relayState, @NonNull String sealed, @NonNull String context, @NonNull Instant expires) {
            this.relayState = relayState;
            this.cookieName = LOGIN_COOKIE_PREFIX + relayState;
            this.sealed = sealed; this.context = context; this.expires = expires;
        }
        @Override public @NonNull String toString() { return "SamlFlow{data=<redacted>}"; }
    }

    static final class LogoutFlow {
        final String relayState;
        final String sealed;
        final String context;
        final Instant expires;
        final boolean post;
        LogoutFlow(@NonNull String relayState, @NonNull String sealed, @NonNull String context, @NonNull Instant expires, boolean post) {
            this.relayState = relayState; this.sealed = sealed; this.context = context; this.expires = expires; this.post = post;
        }
        @Override public @NonNull String toString() { return "SamlLogoutFlow{data=<redacted>}"; }
    }
}
