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
import com.revetsec.BrowserRequestOriginResult;
import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.json.JsonObject;
import com.revetsec.oauth.*;
import com.revetsec.oidc.*;
import com.revetsec.soklet.SokletOAuth;
import com.revetsec.soklet.SokletBrowserRequestOrigins;
import com.soklet.HttpMethod;
import com.soklet.Request;
import com.soklet.Response;
import com.soklet.ResponseCookie;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/** The app owns browser binding, cookies, sessions, and its bounded opt-in replay journal. */
final class PlaygroundOidc {
    private final BrowserSessions sessions;
    private final SafeViews views;
    private final StateSealer sealer;
    private final PendingAuthorizationStore pending;
    private final Clock clock;

    PlaygroundOidc(@NonNull BrowserSessions sessions, @NonNull SafeViews views, @NonNull Clock clock) {
        this(sessions, views, clock, InMemoryPendingAuthorizationStore.builder().clock(clock).maximumLiveEntries(256)
                .maximumChargedBytes(1_048_576L).maximumOpaqueRecordBytes(8192).build());
    }

    PlaygroundOidc(@NonNull BrowserSessions sessions, @NonNull SafeViews views, @NonNull Clock clock,
            @NonNull PendingAuthorizationStore pending) {
        this.sessions = sessions; this.views = views; this.clock = clock; this.pending = pending;
        sealer = StateSealer.withActiveKey(SealingKey.fromBase64("playground-run",
                Base64.getEncoder().encodeToString(LocalSecrets.randomBytes()))).clock(clock).build();
    }

    @NonNull Response begin(@NonNull PlaygroundConfig config, @NonNull OidcClient client,
            BrowserSessions.@NonNull Session session, boolean sealed, boolean formPost, boolean capture) {
        synchronized (session) {
            if (session.journal != null)
                return PlaygroundResources.fixed(409, "One journaled demonstration per session.");
            // A callback holds this monitor until it finishes, so a flow found here is one the user left unfinished.
            Flow earlier = session.flow;
            AuthorizationStartResult start = client.beginAuthenticationResult(OidcAuthenticationOptions.builder()
                    .responseMode(formPost ? AuthorizationRequestOptions.ResponseMode.FORM_POST
                            : AuthorizationRequestOptions.ResponseMode.QUERY).build());
            if (start instanceof AuthorizationStartResult.Unavailable)
                return PlaygroundResources.fixed(503, "Authentication service unavailable.");
            if (!(start instanceof AuthorizationStartResult.Prepared prepared))
                return PlaygroundResources.fixed(400, "Authentication request rejected.");
            AuthorizationRedirect redirect = prepared.getRedirect();
            if (!sessions.isActive(session)) return PlaygroundResources.fixed(400, "Browser session expired or closed.");
            if (!config.authorizationOrigins.contains(BrowserRequestOriginPolicy.originForEndpoint(redirect.getAuthorizationUri())))
                return PlaygroundResources.fixed(503, "The authorization endpoint origin is not configured.");
            String context = "playground-oidc:" + session.binding.toSecretString();
            String sealedForm = sealed ? redirect.getPendingAuthorization().toSealedForm(sealer, context) : "store";
            if (sealedForm.length() > 3800) throw new IllegalStateException("Pending cookie exceeds local cap.");
            if (!sealed && redirect.getPendingAuthorization().saveToResult(pending, session.binding)
                    != PendingAuthorizationSaveResult.SAVED)
                return PlaygroundResources.fixed(503, "Pending authorization could not be saved.");
            Flow flow = new Flow(client, config.callbackUri(), config.providerReturnOriginPolicy, redirect.getPerFlowCookieName(),
                    context, redirect.getPendingAuthorization().getExpiresAt(), sealed,
                    capture && config.replayEnabled, sealedForm);
            long cookieSeconds = BrowserSessions.remainingCookieSeconds(clock.instant(), flow.expires);
            if (cookieSeconds < 1) return PlaygroundResources.fixed(400, "Pending authorization expired.");
            ResponseCookie flowCookie = ResponseCookie.with(redirect.getPerFlowCookieName(), sealedForm)
                    .path("/").secure(true).httpOnly(true).sameSite(ResponseCookie.SameSite.NONE)
                    .maxAge(Duration.ofSeconds(cookieSeconds)).build();
            Response response = SokletOAuth.redirect(redirect.getAuthorizationUri(),
                    earlier == null ? Set.of(flowCookie) : Set.of(flowCookie, clearCookie(earlier.cookieName)));
            if (!sessions.saveOidcFlow(session, flow, redirect))
                return PlaygroundResources.fixed(400, "Browser session or authorization request is no longer available.");
            return response;
        }
    }

    @NonNull Response callback(@NonNull Request request) {
        if (request.getHttpMethod() != HttpMethod.GET && request.getHttpMethod() != HttpMethod.POST)
            return PlaygroundResources.fixed(405, "Method not allowed.");
        BrowserSessions.Session session = sessions.find(request).orElse(null);
        if (session == null) return PlaygroundResources.fixed(400, "Browser binding is required.");
        synchronized (session) {
            Flow flow = session.flow;
            if (flow == null) return PlaygroundResources.fixed(400, "Pending authorization is unavailable.");
            if (!opaqueFormPost(request)
                    && !(SokletBrowserRequestOrigins.browserRequestOriginResultFor(flow.returnOriginPolicy, request)
                    instanceof BrowserRequestOriginResult.Allowed))
                return PlaygroundResources.fixed(403, "Request denied.");
            var parsed = SokletOAuth.authorizationResponseResultFor(request);
            if (!(parsed instanceof com.revetsec.soklet.SokletOAuthCallbackResult.Succeeded read))
                return PlaygroundResources.fixed(400, "Callback rejected.");
            AuthorizationResponse response = read.getResponse();
            String browserCookie = BrowserSessions.cookieValue(request, flow.cookieName).orElse("");
            if (response.getPerFlowCookieName().filter(flow.cookieName::equals).isEmpty() || !browserCookie.equals(flow.cookieValue))
                return PlaygroundResources.fixed(400, "Browser binding is required.");
            session.flow = null;
            ResponseCookie clear = clearCookie(flow.cookieName);
            try {
                if (!clock.instant().isBefore(flow.expires))
                    return PlaygroundResources.fixed(400, "Pending authorization expired.").copy().cookies(List.of(clear)).finish();
                PendingAuthorizationSource source = flow.sealed
                        ? PendingAuthorizationSource.fromSealedForm(browserCookie, sealer, flow.context)
                        : PendingAuthorizationSource.fromStore(pending, session.binding);
                int callbackBytes = 0;
                for (var entry : response.getParameters().entrySet()) {
                    callbackBytes += entry.getKey().getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
                    for (String value : entry.getValue()) callbackBytes += value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
                }
                if (callbackBytes > 24_576) throw new IllegalArgumentException("Callback journal exceeds cap.");
                if (flow.capture) session.journal = new Journal(response, source, flow.client, flow.callback,
                        flow.expires, flow.sealed);
                OidcAuthenticationResult result = flow.client.completeAuthenticationResult(response, source, flow.callback);
                if (result instanceof OidcAuthenticationResult.Failed) {
                    session.journal = null;
                    return PlaygroundResources.fixed(503, "Authentication service unavailable.")
                            .copy().cookies(List.of(clear)).finish();
                }
                if (!(result instanceof OidcAuthenticationResult.Succeeded authenticated))
                    return PlaygroundResources.fixed(400, "Authentication rejected.").copy().cookies(List.of(clear)).finish();
                OidcAuthentication authentication = authenticated.getAuthentication();
                JsonObject identity = JsonObject.builder().put("issuer", authentication.getIssuer())
                        .put("subject", views.partition(authentication.getIssuer(), authentication.getSubject(), "local"))
                        .put("validation", "Completed OIDC authentication profile").build();
                ResponseCookie sessionCookie;
                try {
                    sessionCookie = sessions.rotate(session, identity);
                } catch (IllegalStateException expiredOrClosed) {
                    session.journal = null;
                    return PlaygroundResources.fixed(400, "Browser session expired or closed.")
                            .copy().cookies(List.of(clear)).finish();
                }
                return SokletOAuth.redirect(flow.callback.resolve("/"), Set.of(clear, sessionCookie));
            } catch (com.revetsec.RevetsecException failure) {
                if (failure instanceof OAuthResponseException responseFailure
                        && responseFailure.getReason() == OAuthException.Reason.CALLBACK_MALFORMED)
                    return PlaygroundResources.fixed(400, "Callback rejected.").copy().cookies(List.of(clear)).finish();
                return PlaygroundResources.fixed(503, "Authentication service unavailable.")
                        .copy().cookies(List.of(clear)).finish();
            } catch (IllegalArgumentException failure) {
                return PlaygroundResources.fixed(400, "Callback rejected.").copy().cookies(List.of(clear)).finish();
            }
        }
    }

    @NonNull JsonObject replay(BrowserSessions.@NonNull Session session) {
        synchronized (session) {
            Journal journal = session.journal;
            session.journal = null; // One attempt; do not create a reusable callback exporter.
            if (journal == null || !clock.instant().isBefore(journal.expires))
                return JsonObject.builder().put("outcome", "Journal unavailable or expired").build();
            String boundary = journal.sealed ? "Sealed cookie: AS single-use code boundary; concurrent replay can race"
                    : "Atomic store: local consume boundary before another code POST";
            try {
                OidcAuthenticationResult result = journal.client.completeAuthenticationResult(journal.response,
                        journal.source, journal.callback);
                if (result instanceof OidcAuthenticationResult.RejectedEndpoint rejected)
                    return JsonObject.builder().put("boundary", boundary)
                            .put("outcome", rejected.getError() == OAuthEndpointError.INVALID_GRANT
                                    ? "AS rejected single-use authorization code" : "AS rejected replay").build();
                return JsonObject.builder().put("boundary", boundary).put("outcome",
                        result instanceof OidcAuthenticationResult.Succeeded
                                ? "Completed by provider; this mode has no local at-most-once guarantee"
                                : "Rejected by normal callback validation").build();
            } catch (com.revetsec.RevetsecException failure) {
                return JsonObject.builder().put("boundary", boundary).put("outcome", "Provider unavailable").build();
            }
        }
    }

    /**
     * A provider page sent with Referrer-Policy: no-referrer, as Keycloak does by default, posts its form with the
     * literal Origin "null". Accept that one value on this callback only. It grants no trust: state, the per-flow
     * cookie, the nonce and the code exchange still bind the login to this browser.
     */
    private static boolean opaqueFormPost(@NonNull Request request) {
        return request.getHttpMethod() == HttpMethod.POST
                && PlaygroundAdmission.headerValues(request, "Origin").equals(List.of("null"));
    }

    private static @NonNull ResponseCookie clearCookie(@NonNull String name) {
        return ResponseCookie.with(name, "").path("/").secure(true).httpOnly(true)
                .sameSite(ResponseCookie.SameSite.NONE).maxAge(Duration.ZERO).build();
    }

    static final class Flow {
        final OidcClient client;
        final URI callback;
        final BrowserRequestOriginPolicy returnOriginPolicy;
        final String cookieName;
        final String context;
        final Instant expires;
        final boolean sealed;
        final boolean capture;
        final String cookieValue;
        Flow(@NonNull OidcClient client, @NonNull URI callback, @NonNull BrowserRequestOriginPolicy returnOriginPolicy,
                @NonNull String cookieName,
                @NonNull String context, @NonNull Instant expires, boolean sealed, boolean capture,
                @NonNull String cookieValue) {
            this.client = client; this.callback = callback; this.returnOriginPolicy = returnOriginPolicy;
            this.cookieName = cookieName;
            this.context = context; this.expires = expires; this.sealed = sealed;
            this.capture = capture; this.cookieValue = cookieValue;
        }
        @Override public @NonNull String toString() { return "OidcFlow{data=<redacted>}"; }
    }

    static final class Journal {
        final AuthorizationResponse response;
        final PendingAuthorizationSource source;
        final OidcClient client;
        final URI callback;
        final Instant expires;
        final boolean sealed;
        Journal(@NonNull AuthorizationResponse response, @NonNull PendingAuthorizationSource source,
                @NonNull OidcClient client, @NonNull URI callback, @NonNull Instant expires, boolean sealed) {
            this.response = response; this.source = source; this.client = client;
            this.callback = callback; this.expires = expires; this.sealed = sealed;
        }
        @Override public @NonNull String toString() { return "ReplayJournal{data=<redacted>}"; }
    }
}
