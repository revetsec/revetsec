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

import com.revetsec.BrowserBinding;
import com.revetsec.json.JsonObject;
import com.revetsec.oauth.AuthorizationRedirect;
import com.revetsec.saml.SamlLogoutRequest;
import com.revetsec.saml.SamlNameId;
import com.revetsec.saml.SamlSessionReference;
import com.soklet.Request;
import com.soklet.ResponseCookie;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/** Application sessions expire without a background worker; a finite cap rejects new entries. */
final class BrowserSessions {
    static final String COOKIE = "__Host-RevetsecPlayground";
    static final Duration LIFETIME = Duration.ofMinutes(10);
    // Reserve before allocating a session. Covers identity (2 KiB UTF-8), the bounded original callback
    // (24 KiB UTF-8), sealed cookie (3,800 ASCII chars), up to 128 hashed logout selectors,
    // bindings and fixed per-entry bookkeeping.
    // This is a charged content budget, not a claim about exact JVM object allocation.
    static final long SESSION_CHARGE_BYTES = 65_536L;
    private final Map<@NonNull String, @NonNull Session> entries = new LinkedHashMap<>();
    // At most 128 fixed-size HMACs per pending SAML attempt, included in its session reservation.
    private static final int MAXIMUM_LOGOUT_SELECTORS = 128;
    private final SafeViews selectorHashes = new SafeViews(LocalSecrets.randomBytes());
    private final Clock clock;
    private final int capacity;
    private final long maximumChargedBytes;

    BrowserSessions(@NonNull Clock clock, int capacity) {
        this(clock, capacity, 8_388_608L);
    }

    BrowserSessions(@NonNull Clock clock, int capacity, long maximumChargedBytes) {
        if (capacity < 1 || capacity > 256) throw new IllegalArgumentException("Session capacity is invalid.");
        if (maximumChargedBytes < SESSION_CHARGE_BYTES || maximumChargedBytes > 16_777_216L)
            throw new IllegalArgumentException("Session byte budget is invalid.");
        this.clock = clock; this.capacity = capacity; this.maximumChargedBytes = maximumChargedBytes;
    }

    synchronized @NonNull Session begin() {
        cleanup();
        if (entries.size() >= capacity || (entries.size() + 1L) * SESSION_CHARGE_BYTES > maximumChargedBytes)
            throw new IllegalStateException("Local session store is full.");
        Session session = new Session(LocalSecrets.randomId(), LocalSecrets.randomId(),
                BrowserBinding.fresh(), clock.instant().plus(LIFETIME));
        entries.put(session.id, session);
        return session;
    }

    synchronized @NonNull Optional<@NonNull Session> find(@NonNull Request request) {
        cleanup();
        String id = cookieValue(request, COOKIE).orElse("");
        Session found = entries.get(id);
        return found == null || found.authenticationClosed ? Optional.empty() : Optional.of(found);
    }

    /** A closed browser marker can correlate a logout return but grants no authentication authority. */
    synchronized @NonNull Optional<@NonNull Session> findForSamlLogout(@NonNull Request request, @NonNull String relayState) {
        cleanup();
        Session marker = entries.get(cookieValue(request, PlaygroundSaml.LOGOUT_BINDING_PREFIX + relayState).orElse(""));
        if (marker == null || !marker.authenticationClosed || marker.samlLogout == null
                || !marker.samlLogout.relayState.equals(relayState)) return Optional.empty();
        return Optional.of(marker);
    }

    synchronized boolean isActive(@NonNull Session session) {
        return isActiveAt(session, clock.instant());
    }

    private boolean isActiveAt(@NonNull Session session, @NonNull Instant now) {
        return entries.get(session.id) == session && !session.authenticationClosed && now.isBefore(session.expires);
    }

    // Max-Age is serialized in whole seconds. A nonpositive value expires the cookie immediately.
    static long remainingCookieSeconds(@NonNull Instant now, @NonNull Instant expires) {
        return Duration.between(now, expires).getSeconds();
    }

    synchronized boolean saveOidcFlow(@NonNull Session session, PlaygroundOidc.@NonNull Flow flow,
            @NonNull AuthorizationRedirect redirect) {
        Instant now = clock.instant();
        if (!isActiveAt(session, now) || session.flow != null || session.journal != null
                || remainingCookieSeconds(now, flow.expires) < 1
                || redirect.getRemainingPushedRequestUriLifetime().filter(Duration::isZero).isPresent())
            return false;
        session.flow = flow;
        return true;
    }

    synchronized boolean saveSamlFlow(@NonNull Session session, PlaygroundSaml.@NonNull Flow flow) {
        cleanup();
        Instant now = clock.instant();
        if (!isActiveAt(session, now) || session.samlFlow != null || remainingCookieSeconds(now, flow.expires) < 1)
            return false;
        session.samlFlow = flow;
        return true;
    }

    synchronized @NonNull Optional<@NonNull SamlClosure> closeSamlAuthority(@NonNull Session session) {
        cleanup();
        if (entries.get(session.id) != session || session.authenticationClosed || session.samlReference == null)
            return Optional.empty();
        SamlSessionReference reference = session.samlReference;
        PlaygroundSaml.Flow login = session.samlFlow;
        PlaygroundOidc.Flow oidc = session.flow;
        if (cancelAuthentication(session)) entries.remove(session.id);
        else session.markerExpires = clock.instant().plus(LIFETIME); // Bounded reservation during signing.
        return Optional.of(new SamlClosure(reference, login == null ? null : login.cookieName,
                oidc == null ? null : oidc.cookieName, session.authenticationGeneration));
    }

    synchronized boolean saveSamlLogout(@NonNull Session session, long generation, PlaygroundSaml.@NonNull LogoutFlow flow) {
        cleanup();
        if (entries.get(session.id) != session || !session.authenticationClosed
                || session.authenticationGeneration != generation || remainingCookieSeconds(clock.instant(), flow.expires) < 1)
            return false;
        session.markerExpires = flow.expires;
        session.samlLogout = flow;
        return true;
    }

    synchronized void retireSamlLogout(@NonNull Session session) {
        if (session.authenticationClosed) {
            session.samlLogout = null;
            entries.remove(session.id, session);
        }
    }

    synchronized @NonNull ResponseCookie rotateSaml(@NonNull Session old, PlaygroundSaml.@NonNull Flow flow,
            @NonNull JsonObject identity, @NonNull SamlSessionReference reference) {
        cleanup();
        if (old.samlFlow != flow) throw new IllegalStateException("SAML login is no longer current.");
        if (!flow.logoutSelectors.isEmpty()) {
            String subject = subjectSelector(reference.getIdentityProviderConnectionId(), reference.getNameId());
            if (flow.logoutSelectors.contains(subject) || reference.getSessionIndex()
                    .map(index -> indexedSelector(subject, index)).filter(flow.logoutSelectors::contains).isPresent())
                throw new IllegalStateException("The provider ended this SAML session during login.");
        }
        // Publish the identity, expiry and reference under the same lock used by IdP logout.
        return rotate(old, identity, reference);
    }

    private static boolean cancelAuthentication(@NonNull Session session) {
        boolean retire = session.authenticationGeneration == Long.MAX_VALUE;
        if (!retire) session.authenticationGeneration++;
        session.authenticationClosed = true;
        session.identity = null; session.flow = null; session.journal = null;
        session.samlReference = null; session.samlFlow = null; session.samlLogout = null;
        return retire;
    }

    record SamlClosure(@NonNull SamlSessionReference reference, @Nullable String loginCookie, @Nullable String oidcCookie,
            long generation) {
        @Override public @NonNull String toString() { return "SamlClosure{data=<redacted>}"; }
    }

    synchronized @NonNull ResponseCookie rotate(@NonNull Session old, @NonNull JsonObject identity) {
        return rotate(old, identity, null);
    }

    private @NonNull ResponseCookie rotate(@NonNull Session old, @NonNull JsonObject identity, @Nullable SamlSessionReference reference) {
        cleanup();
        if (identity.toJson().getBytes(StandardCharsets.UTF_8).length > 2048)
            throw new IllegalArgumentException("Redacted browser identity exceeds cap.");
        if (entries.get(old.id) != old || old.authenticationClosed || old.authenticationGeneration == Long.MAX_VALUE)
            throw new IllegalStateException("Browser session expired or closed.");
        String id = LocalSecrets.randomId();
        String csrf = LocalSecrets.randomId();
        Instant now = clock.instant();
        Instant expires = now.plus(LIFETIME);
        Instant providerExpiry = reference == null ? null : reference.getSessionNotOnOrAfter().orElse(null);
        if (providerExpiry != null && providerExpiry.isBefore(expires)) expires = providerExpiry;
        long seconds = remainingCookieSeconds(now, expires);
        if (seconds < 1 || !now.isBefore(old.expires))
            throw new IllegalStateException("Browser session expired.");
        Session rotated = new Session(id, csrf, old.binding, expires);
        ResponseCookie browserCookie = cookie(rotated, Duration.ofSeconds(seconds));
        rotated.identity = identity;
        rotated.journal = old.journal;
        rotated.samlReference = reference;
        entries.remove(old.id);
        old.flow = null; old.journal = null; old.samlReference = null;
        entries.put(rotated.id, rotated);
        return browserCookie;
    }

    synchronized void cleanup() {
        Instant now = clock.instant();
        entries.values().removeIf(session -> {
            Instant expires = session.markerExpires == null ? session.expires : session.markerExpires;
            if (now.isBefore(expires)) return false;
            session.samlLogout = null;
            return true;
        });
        // Do not acquire a session monitor while holding the store monitor: completion rotates under the session.
        for (Session session : entries.values()) {
            PlaygroundOidc.Flow flow = session.flow;
            PlaygroundOidc.Journal journal = session.journal;
            if (flow != null && !now.isBefore(flow.expires)) session.flow = null;
            if (journal != null && !now.isBefore(journal.expires)) session.journal = null;
            PlaygroundSaml.Flow samlFlow = session.samlFlow;
            if (samlFlow != null && !now.isBefore(samlFlow.expires)) session.samlFlow = null;
        }
    }

    synchronized int endMatchingSamlSessions(@NonNull SamlLogoutRequest request) {
        cleanup();
        int ended = 0;
        Set<String> selectors = null;
        var iterator = entries.values().iterator();
        while (iterator.hasNext()) {
            Session session = iterator.next();
            SamlSessionReference reference = session.samlReference;
            if (reference != null && reference.getIdentityProviderConnectionId().equals(request.getIdentityProviderConnectionId())
                    && sameNameId(reference.getNameId(), request.getNameId())
                    && (request.getSessionIndexes().isEmpty()
                        || reference.getSessionIndex().filter(request.getSessionIndexes()::contains).isPresent())) {
                cancelAuthentication(session);
                iterator.remove();
                ended++;
                continue;
            }
            PlaygroundSaml.Flow flow = session.samlFlow;
            if (flow != null) {
                if (selectors == null) selectors = logoutSelectors(request);
                flow.logoutSelectors.addAll(selectors);
                // The unknown subject of an older attempt can no longer be checked at capacity.
                if (flow.logoutSelectors.size() > MAXIMUM_LOGOUT_SELECTORS) session.samlFlow = null;
            }
        }
        return ended;
    }

    private @NonNull Set<@NonNull String> logoutSelectors(@NonNull SamlLogoutRequest request) {
        String subject = subjectSelector(request.getIdentityProviderConnectionId(), request.getNameId());
        if (request.getSessionIndexes().isEmpty()) return Set.of(subject);
        Set<String> indexes = new HashSet<>();
        for (String index : request.getSessionIndexes()) indexes.add(indexedSelector(subject, index));
        return indexes;
    }

    private @NonNull String subjectSelector(@NonNull String connection, @NonNull SamlNameId name) {
        JsonObject.Builder fields = JsonObject.builder().put("value", name.getValue());
        name.getFormat().ifPresent(value -> fields.put("format", value));
        name.getNameQualifier().ifPresent(value -> fields.put("nameQualifier", value));
        name.getSpNameQualifier().ifPresent(value -> fields.put("spNameQualifier", value));
        name.getSpProvidedId().ifPresent(value -> fields.put("spProvidedId", value));
        return selectorHashes.partition(connection, fields.build().toJson(), "SAML subject");
    }

    private @NonNull String indexedSelector(@NonNull String subject, @NonNull String index) {
        return selectorHashes.partition(subject, index, "SAML session");
    }

    private static boolean sameNameId(@NonNull SamlNameId left, @NonNull SamlNameId right) {
        return left.getValue().equals(right.getValue()) && left.getFormat().equals(right.getFormat())
                && left.getNameQualifier().equals(right.getNameQualifier())
                && left.getSpNameQualifier().equals(right.getSpNameQualifier())
                && left.getSpProvidedId().equals(right.getSpProvidedId());
    }

    synchronized int size() { cleanup(); return entries.size(); }
    synchronized long chargedBytes() { cleanup(); return entries.size() * SESSION_CHARGE_BYTES; }

    /** Parse the raw field once, before a cookie-pair convenience map loses duplicate names. */
    static @NonNull Optional<@NonNull String> cookieValue(@NonNull Request request, @NonNull String selectedName) {
        java.util.List<String> fields = PlaygroundAdmission.headerValues(request, "Cookie");
        if (fields.size() != 1 || fields.get(0).length() > 8192) return Optional.empty();
        String raw = fields.get(0);
        if (raw.endsWith(";") || raw.chars().anyMatch(c -> c < 32 || c > 126)) return Optional.empty();
        java.util.Set<String> names = new HashSet<>();
        String selected = null;
        int start = 0;
        while (start < raw.length()) {
            if (names.size() == 32) return Optional.empty();
            int end = raw.indexOf(';', start);
            if (end < 0) end = raw.length();
            String pair = raw.substring(start, end).strip();
            int equals = pair.indexOf('=');
            if (equals < 1) return Optional.empty();
            String name = pair.substring(0, equals);
            String value = pair.substring(equals + 1);
            if (name.length() > 128 || !name.matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+") || !names.add(name)
                    || value.length() > 4096 || value.chars().anyMatch(c -> c < 33 || c > 126 || c == '"' || c == ',' || c == '\\'))
                return Optional.empty();
            if (name.equals(selectedName)) selected = value;
            start = end + 1;
        }
        return Optional.ofNullable(selected);
    }

    @NonNull ResponseCookie cookie(@NonNull Session session) {
        Duration remaining = Duration.between(clock.instant(), session.expires);
        return cookie(session, remaining.isNegative() ? Duration.ZERO : remaining);
    }

    private static @NonNull ResponseCookie cookie(@NonNull Session session, @NonNull Duration remaining) {
        // SameSite=None is deliberate: the synthetic provider's cross-site form_post needs the binding.
        return ResponseCookie.with(COOKIE, session.id).path("/").secure(true).httpOnly(true)
                .sameSite(ResponseCookie.SameSite.NONE).maxAge(remaining).build();
    }

    static boolean csrfMatches(@NonNull Session session, @Nullable String candidate) {
        return candidate != null && candidate.length() == session.csrf.length()
                && MessageDigest.isEqual(session.csrf.getBytes(StandardCharsets.US_ASCII),
                        candidate.getBytes(StandardCharsets.US_ASCII));
    }

    static final class Session {
        final String id;
        final String csrf;
        final BrowserBinding binding;
        final Instant expires;
        private @Nullable Instant markerExpires; // Guarded by the store monitor.
        volatile @Nullable JsonObject identity;
        volatile long authenticationGeneration;
        volatile boolean authenticationClosed;
        volatile PlaygroundOidc.@Nullable Flow flow;
        volatile PlaygroundOidc.@Nullable Journal journal;
        volatile PlaygroundSaml.@Nullable Flow samlFlow;
        volatile PlaygroundSaml.@Nullable LogoutFlow samlLogout;
        volatile @Nullable SamlSessionReference samlReference;
        Session(@NonNull String id, @NonNull String csrf, @NonNull BrowserBinding binding, @NonNull Instant expires) {
            this.id = id; this.csrf = csrf; this.binding = binding; this.expires = expires;
        }
        @Override public @NonNull String toString() { return "BrowserSession{data=<redacted>}"; }
    }
}
