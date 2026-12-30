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
package example.passkeys;

import com.revetsec.BrowserRequestOriginPolicy;
import com.revetsec.BrowserRequestOriginResult;
import com.revetsec.OperationBinding;
import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import com.revetsec.soklet.SokletBrowserRequestOrigins;
import com.revetsec.webauthn.InMemoryWebAuthnStore;
import com.revetsec.webauthn.WebAuthnAuthentication;
import com.revetsec.webauthn.WebAuthnAuthenticationRequestResult;
import com.revetsec.webauthn.WebAuthnAuthenticationResult;
import com.revetsec.webauthn.WebAuthnReauthenticationResult;
import com.revetsec.webauthn.WebAuthnCredentialListResult;
import com.revetsec.webauthn.WebAuthnCredentialRemovalResult;
import com.revetsec.webauthn.WebAuthnRecoveryGate;
import com.revetsec.webauthn.WebAuthnRegistrationMode;
import com.revetsec.webauthn.WebAuthnRegistrationOptions;
import com.revetsec.webauthn.WebAuthnRegistration;
import com.revetsec.webauthn.WebAuthnRegistrationRequestResult;
import com.revetsec.webauthn.WebAuthnRegistrationResult;
import com.revetsec.webauthn.WebAuthnRejectionReason;
import com.revetsec.webauthn.WebAuthnRelyingParty;
import com.revetsec.webauthn.WebAuthnSecondFactor;
import com.revetsec.webauthn.WebAuthnSecondFactorResult;
import com.revetsec.webauthn.WebAuthnUserVerificationResult;
import com.soklet.MarshaledResponse;
import com.soklet.Request;
import com.soklet.annotation.GET;
import com.soklet.annotation.POST;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.function.Consumer;
import java.util.function.Supplier;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/** One disposable, single-account browser demonstration; identity and sessions belong to this app. */
public final class PasskeyApp {
    private static final String CSP = "default-src 'none'; script-src 'self'; connect-src 'self'; "
            + "form-action 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'";
    private final @NonNull BrowserRequestOriginPolicy browserOriginPolicy;
    private final @NonNull String authority;
    /** The account's password. A real application stores only a hash of it, for example from PasswordHasher. */
    private volatile @NonNull String password;
    /** After a password reset no passkey signs in alone until the owner has checked the list of passkeys. */
    private volatile boolean passkeysUnderReview;
    private final @NonNull Object resetLock = new Object();
    private @Nullable String resetCode;
    private @NonNull Instant resetBefore = Instant.MIN;
    private final @NonNull Clock clock;
    /** Reaches the owner outside this browser session. */
    private final @NonNull Consumer<@NonNull String> ownerMail;
    /** False for an injected account, whose password and second factors this example does not store. */
    private final boolean accountInMemory;
    private final byte @NonNull [] accountHandle;
    private final @NonNull ConcurrentMap<@NonNull String, @NonNull CredentialMetadata> credentialMetadata =
            new ConcurrentHashMap<>();
    private final @NonNull PasskeySessions sessions;
    private final @NonNull String namespace;
    // The in-memory demo has a single account and a single writer process. Never hold this lock over a store call.
    private final @NonNull Object signalLock = new Object();
    private int changes;
    private long revision;
    private volatile @NonNull String accountGeneration = java.util.UUID.randomUUID().toString();
    private @Nullable String lastRemoval;
    private @Nullable String removalContext;

    void beginChange() {
        synchronized (this.signalLock) {
            this.changes++;
            this.lastRemoval = null;
            this.removalContext = null;
            this.revision++;
        }
    }

    void endChange() {
        synchronized (this.signalLock) {
            this.revision++;
            this.changes--;
        }
    }

    private @NonNull String encodedHandle() {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(this.accountHandle);
    }

    private final @NonNull String relyingPartyId;
    private final @NonNull AtomicLong requestIds = new AtomicLong();
    private final @NonNull Object publicationOwner = new Object();
    private final @NonNull WebAuthnRelyingParty relyingParty;
    private final @NonNull WebAuthnRecoveryGate admissionGate;
    private final @NonNull AtomicBoolean admissionOpen;
    private final @NonNull String storageNotice;
    private final byte @NonNull [] script;

    PasskeyApp(@NonNull String origin, @NonNull String relyingPartyId,
            @NonNull String accessKey, @NonNull Clock clock) throws IOException {
        this(origin, relyingPartyId, accessKey, clock,
                message -> System.out.println("Mail to the account owner: " + message));
    }

    PasskeyApp(@NonNull String origin, @NonNull String relyingPartyId, @NonNull String accessKey,
            @NonNull Clock clock, @NonNull Consumer<@NonNull String> ownerMail) throws IOException {
        this(origin, relyingPartyId, accessKey, clock, ownerMail, freshSetup(origin, relyingPartyId));
    }

    /**
     * Uses application-owned account identity, store, sealing keys and recovery gate. Browser
     * sessions remain local to this example process; callers must coordinate them separately
     * before routing one session across nodes. The supplied relying party must use the same
     * trusted RP ID and origin. Supply the same reentrant recovery gate instance to the relying
     * party and this constructor so a permit spans both verification and the session transition.
     * Its construction is an application configuration decision. The trusted credential namespace
     * must exactly match the supplied relying party; proofs from another scope refuse. Use
     * PasskeyPlayground.config so immutable app-owned request IDs and write-failure cleanup
     * span the actual Soklet response boundary. This constructor offers no security key as a second
     * factor, no automatic passkey and no password reset: this example keeps that account state in
     * memory, and a restart would forget that a second factor is required.
     */
    public PasskeyApp(@NonNull String origin, @NonNull String relyingPartyId,
            @NonNull String accessKey, @NonNull Clock clock,
            byte @NonNull [] accountHandle, @NonNull String credentialNamespace,
            @NonNull WebAuthnRelyingParty relyingParty,
            @NonNull WebAuthnRecoveryGate admissionGate)
            throws IOException {
        this(origin, relyingPartyId, accessKey, clock, message -> { }, new Setup(accountHandle, credentialNamespace,
                relyingParty, admissionGate, new AtomicBoolean(true), "Application-owned passkey state. Browser "
                + "sessions are local to this process and expire on restart.", false));
    }

    private PasskeyApp(@NonNull String origin, @NonNull String relyingPartyId,
            @NonNull String accessKey, @NonNull Clock clock, @NonNull Consumer<@NonNull String> ownerMail,
            @NonNull Setup setup) throws IOException {
        URI parsed = URI.create(origin);
        boolean development = relyingPartyId.equals("localhost") && "http".equals(parsed.getScheme());
        if (!development && !"https".equals(parsed.getScheme()) || !relyingPartyId.equals(parsed.getHost())
                || parsed.getRawUserInfo() != null || parsed.getRawQuery() != null
                || parsed.getRawFragment() != null || !parsed.getRawPath().isEmpty()
                || parsed.getPort() == 0 || parsed.getPort() > 65535
                || !origin.equals(parsed.toString())) throw new IllegalArgumentException("Invalid passkey origin");
        if (!accessKey.matches("[A-Za-z0-9_-]{43}")) throw new IllegalArgumentException("Invalid access key");
        this.browserOriginPolicy = BrowserRequestOriginPolicy.withAllowedOrigins(Set.of(parsed))
                .allowInsecureLoopback(development).build();
        this.authority = parsed.getRawAuthority();
        this.password = accessKey;
        this.clock = clock;
        this.ownerMail = Objects.requireNonNull(ownerMail);
        this.accountInMemory = setup.accountInMemory;
        if (setup.accountHandle.length < 1 || setup.accountHandle.length > 64)
            throw new IllegalArgumentException("Invalid account handle");
        this.accountHandle = setup.accountHandle.clone();
        this.namespace = Objects.requireNonNull(setup.credentialNamespace);
        this.relyingPartyId = relyingPartyId;
        this.sessions = new PasskeySessions(clock, 64, this.accountHandle, this.namespace, relyingPartyId);
        this.relyingParty = Objects.requireNonNull(setup.relyingParty);
        this.admissionGate = Objects.requireNonNull(setup.admissionGate);
        this.admissionOpen = setup.admissionOpen;
        this.storageNotice = setup.storageNotice;
        try (InputStream resource = PasskeyApp.class.getResourceAsStream("/passkeys/app.js")) {
            if (resource == null) throw new IOException("Passkey browser script missing");
            this.script = resource.readAllBytes();
        }
    }

    private static @NonNull Setup freshSetup(@NonNull String origin, @NonNull String relyingPartyId) {
        AtomicBoolean admissionOpen = new AtomicBoolean(true);
        byte[] sealingMaterial = Base64.getUrlDecoder().decode(PasskeySessions.randomId());
        StateSealer sealer = StateSealer.withActiveKey(SealingKey.fromBase64("passkey-demo",
                Base64.getEncoder().encodeToString(sealingMaterial))).build();
        java.util.Arrays.fill(sealingMaterial, (byte) 0);
        WebAuthnRecoveryGate freshProcessOnly = remaining -> {
            if (!admissionOpen.get() || remaining.isNegative() || remaining.isZero()
                    || Thread.currentThread().isInterrupted()) return null;
            return new WebAuthnRecoveryGate.Permit() {
                @Override public @NonNull Boolean isCurrent() { return admissionOpen.get(); }
                @Override public void close() { }
            };
        };
        String namespace = "fresh-" + PasskeySessions.randomId();
        // Only the RP ID localhost accepts a plain HTTP origin. A real site keeps withRelyingPartyId.
        WebAuthnRelyingParty.Builder relyingPartyBuilder = (relyingPartyId.equals("localhost")
                ? WebAuthnRelyingParty.withLocalhostForDevelopment()
                : WebAuthnRelyingParty.withRelyingPartyId(relyingPartyId))
                .relyingPartyName("Revetsec Passkey Demo").allowedOrigins(Set.of(origin))
                .credentialNamespace(namespace)
                .store(InMemoryWebAuthnStore.fromLimits(1024, 8_388_608L))
                .stateSealer(sealer).recoveryGate(freshProcessOnly);
        var diagnostics = relyingPartyBuilder.configurationDiagnostics();
        if (!diagnostics.isEmpty()) throw new IllegalStateException("Passkey builder configuration: " + diagnostics);
        WebAuthnRelyingParty relyingParty = relyingPartyBuilder.build();
        return new Setup(Base64.getUrlDecoder().decode(PasskeySessions.randomId()), namespace, relyingParty,
                freshProcessOnly, admissionOpen, "Single-process disposable account. Passkeys, sessions and "
                + "sealing key disappear on restart.", true);
    }

    private record Setup(byte @NonNull [] accountHandle, @NonNull String credentialNamespace,
            @NonNull WebAuthnRelyingParty relyingParty,
            @NonNull WebAuthnRecoveryGate admissionGate, @NonNull AtomicBoolean admissionOpen,
            @NonNull String storageNotice, boolean accountInMemory) { }

    /** Application-owned display data; none of these fields authorizes a credential or session. */
    private record CredentialMetadata(@NonNull String credentialId, @NonNull WebAuthnRegistrationMode mode,
            @Nullable UUID aaguid,
            boolean backupEligible, boolean backedUp, boolean userVerifiedAtRegistration) {
        private static @NonNull CredentialMetadata from(@NonNull WebAuthnRegistration registration) {
            byte[] id = registration.getCredentialId();
            try {
                return new CredentialMetadata(Base64.getUrlEncoder().withoutPadding().encodeToString(id),
                        registration.getMode(), registration.getAaguid().orElse(null), registration.isBackupEligible(),
                        registration.isBackedUp(), registration.isUserVerifiedAtRegistration());
            } finally {
                java.util.Arrays.fill(id, (byte) 0);
            }
        }

        private @NonNull CredentialMetadata withBackupState(boolean eligible, boolean backedUp) {
            return new CredentialMetadata(this.credentialId, this.mode, this.aaguid, eligible, backedUp,
                    this.userVerifiedAtRegistration);
        }

        private @NonNull JsonObject json() {
            JsonObject.Builder value = JsonObject.builder().put("credentialId", this.credentialId)
                    .put("metadataAvailable", true).put("mode", this.mode.name())
                    .put("backupEligible", this.backupEligible)
                    .put("backedUp", this.backedUp)
                    .put("userVerifiedAtRegistration", this.userVerifiedAtRegistration);
            if (this.aaguid == null) value.putNull("aaguid");
            else value.put("aaguid", this.aaguid.toString());
            return value.build();
        }
    }

    @GET("/") public @NonNull MarshaledResponse index(@NonNull Request request) {
        return admittedResponse(() -> indexRoute(request));
    }

    private @NonNull MarshaledResponse indexRoute(@NonNull Request request) {
        if (!host(request)) return text(403, "Request denied.");
        try {
            PasskeySessions.Session previous = this.sessions.find(request).orElse(null);
            boolean newSession = previous == null;
            PasskeySessions.Session session = previous == null ? this.sessions.begin() : previous;
            String html = "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
                    + "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                    + "<title>Revetsec passkey demo</title></head><body data-authenticated='"
                    + session.authenticated + "' data-csrf='" + session.csrf + "' data-step='" + step(session)
                    + (session.authenticated && this.accountInMemory && !this.passkeysUnderReview
                       ? "' data-rp='" + this.relyingPartyId + "' data-handle='" + encodedHandle()
                         + "' data-generation='" + this.accountGeneration + "' data-context='" + session.signalContext : "")
                    + "' data-upgrade='" + (!this.passkeysUnderReview && this.sessions.mayUpgrade(session)) + "'>"
                    + "<h1>Revetsec passkey demo</h1><p>" + this.storageNotice + "</p>"
                    + "<p><label><input id='security-key' type='checkbox'> Use a physical security key</label>"
                    + " (choose this before registering to save the passkey on your key).</p>"
                    + "<p id='password-needed' hidden>Your passkey was accepted. Enter the password too.</p>"
                    + "<section id='login'><label>Password (the demo access key) <input id='access' type='password' autocomplete='off' maxlength='128'></label>"
                    + "<button id='access-login'>Sign in with password</button> <button id='sign-in'>Sign in with passkey</button></section>"
                    + "<section id='reset'" + (this.accountInMemory ? "" : " data-unavailable='true'") + " hidden>"
                    + "<button id='reset-start'>Send a password reset code</button>"
                    + "<label>Reset code <input id='reset-code' type='password' autocomplete='off' maxlength='43'></label>"
                    + "<label>New password <input id='new-password' type='password' autocomplete='off' maxlength='128'></label>"
                    + "<button id='reset-finish'>Change password</button></section>"
                    + "<section id='second-factor' hidden><p>The password is correct. Use your security key to finish.</p>"
                    + "<button id='second-factor-sign-in'>Use security key</button></section>"
                    + "<section id='review' hidden><p>The password was changed and all other sessions ended. Check your passkeys and "
                    + "security keys: remove each one that you do not recognize. Passkeys do not sign in alone until you finish.</p>"
                    + "<button id='review-finish'>These are all mine</button></section>"
                    + "<section id='account' hidden><p>Signed in to the fixed demo account.</p>"
                    + "<label>Management approval key <input id='management-access' type='password' autocomplete='off' maxlength='128'></label>"
                    + "<button id='register'>Register passkey</button> "
                    + (this.accountInMemory ? "<button id='register-security-key'>Add a security key as second factor</button> " : "")
                    + "<button id='list'>List passkeys</button>"
                    + (this.accountInMemory ? "<fieldset><legend>Optional browser updates</legend>"
                    + "<label><input id='signal-opt-in' type='checkbox'> Use only disposable credentials. "
                    + "A provider may hide or delete passkeys missing from this account.</label> "
                    + "<button id='signal-list'>Review accepted passkeys</button> "
                    + "<button id='signal-details'>Refresh account details</button>"
                    + "<p id='signal-status' role='status'></p></fieldset>" : "")
                    + "<button id='reauth'>Reauthenticate for sensitive action</button> "
                    + "<button id='sensitive'>Perform sensitive action</button> <button id='logout'>Sign out</button></section>"
                    + "<ul id='credentials'></ul><p id='status' role='status' aria-live='polite'></p><script src='/app.js' defer></script></body></html>";
            MarshaledResponse response = response(200, "text/html; charset=UTF-8",
                    html.getBytes(StandardCharsets.UTF_8));
            return newSession ? response.copy().cookies(List.of(this.sessions.cookie(session))).finish() : response;
        } catch (IllegalStateException capacity) {
            return text(503, "Local demo unavailable.");
        }
    }

    @GET("/app.js") public @NonNull MarshaledResponse script(@NonNull Request request) {
        return admittedResponse(() -> scriptRoute(request));
    }

    private @NonNull MarshaledResponse scriptRoute(@NonNull Request request) {
        return host(request) ? response(200, "text/javascript; charset=UTF-8", this.script)
                : text(403, "Request denied.");
    }

    @POST("/access-login") public @NonNull MarshaledResponse accessLogin(@NonNull Request request) {
        return admittedResponse(() -> accessLoginRoute(request));
    }

    private @NonNull MarshaledResponse accessLoginRoute(@NonNull Request request) {
        PasskeySessions.Session session = admitted(request, false);
        if (session == null || !emptyBody(request) || !passwordApproved(request)) return text(403, "Request denied.");
        String sealedSignIn = session.sealedSignIn;
        if (sealedSignIn == null) return passwordVerified(session);
        // This browser already used a passkey, so the password is the other factor of the same sign-in. The call also
        // refuses a passkey that was removed while the user typed the password.
        WebAuthnUserVerificationResult result = this.relyingParty.establishUserVerificationResult(
                sealedSignIn, this.accountHandle, session.binding);
        if (result instanceof WebAuthnUserVerificationResult.Established)
            return replaced(() -> this.sessions.rotate(session, true), "Signed in.");
        if (result instanceof WebAuthnUserVerificationResult.ReconciliationRequired) return reconciliationRequired();
        if (result instanceof WebAuthnUserVerificationResult.Indeterminate) return uncertain();
        return result instanceof WebAuthnUserVerificationResult.Rejected rejected
                ? rejected("user verification", rejected.getReason(), "Authentication rejected.")
                : text(503, "Local demo unavailable.");
    }

    /** The password alone signs nobody in while the account has a security key. */
    private @NonNull MarshaledResponse passwordVerified(PasskeySessions.@NonNull Session session) {
        return this.credentialMetadata.values().stream()
                .anyMatch(credential -> credential.mode() == WebAuthnRegistrationMode.SECURITY_KEY)
                ? replaced(() -> this.sessions.awaitSecondFactor(session), "Use your security key.")
                : signedInWithPassword(session);
    }

    private @NonNull MarshaledResponse signedInWithPassword(PasskeySessions.@NonNull Session session) {
        return replaced(() -> this.accountInMemory ? this.sessions.signedInWithPassword(session)
                : this.sessions.rotate(session, true), "Signed in.");
    }

    @POST("/second-factor/start") public @NonNull MarshaledResponse beginSecondFactor(@NonNull Request request) {
        return admittedResponse(() -> {
            PasskeySessions.Session session = admitted(request, false);
            if (session == null || !session.passwordVerified || !emptyBody(request))
                return text(403, "Request denied.");
            return authenticationStart(this.relyingParty.beginSecondFactorResult(this.accountHandle, session.binding));
        });
    }

    @POST("/second-factor/finish") public @NonNull MarshaledResponse finishSecondFactor(@NonNull Request request) {
        return admittedResponse(() -> finishSecondFactorRoute(request));
    }

    private @NonNull MarshaledResponse finishSecondFactorRoute(@NonNull Request request) {
        PasskeySessions.Session session = admitted(request, false);
        byte[] body = credentialBody(request);
        String ceremony = ceremonyId(request);
        if (session == null || !session.passwordVerified || body == null || ceremony == null)
            return text(403, "Request denied.");
        WebAuthnSecondFactorResult result = this.relyingParty.completeSecondFactorResult(
                this.accountHandle, ceremony, body, session.binding);
        if (result instanceof WebAuthnSecondFactorResult.Succeeded success) {
            WebAuthnSecondFactor factor = success.getSecondFactor();
            if (!MessageDigest.isEqual(this.accountHandle, factor.getUserHandle())
                    || !this.namespace.equals(factor.getCredentialNamespace())
                    || !this.relyingPartyId.equals(factor.getRelyingPartyId()))
                return text(403, "Request denied.");
            updateBackupState(factor.getCredentialId(), factor.isBackupEligible(), factor.isBackedUp());
            return signedInWithPassword(session);
        }
        if (result instanceof WebAuthnSecondFactorResult.ReconciliationRequired) return reconciliationRequired();
        if (result instanceof WebAuthnSecondFactorResult.Indeterminate) return uncertain();
        return result instanceof WebAuthnSecondFactorResult.Rejected rejected
                ? rejected("second factor", rejected.getReason(), "Authentication rejected.")
                : text(503, "Local demo unavailable.");
    }

    @POST("/reset/start") public @NonNull MarshaledResponse beginReset(@NonNull Request request) {
        return admittedResponse(() -> {
            if (!this.accountInMemory || admitted(request, false) == null || !emptyBody(request))
                return text(403, "Request denied.");
            String code = PasskeySessions.randomId();
            synchronized (this.resetLock) {
                this.resetCode = code;
                this.resetBefore = this.clock.instant().plus(Duration.ofMinutes(10));
            }
            this.ownerMail.accept("Password reset code, valid for ten minutes: " + code);
            return text(200, "A reset code was sent to the account owner.");
        });
    }

    /** The code replaces only the password. A security key is still required, and the passkey review follows. */
    @POST("/reset/finish") public @NonNull MarshaledResponse finishReset(@NonNull Request request) {
        return admittedResponse(() -> {
            PasskeySessions.Session session = admitted(request, false);
            List<String> codes = headers(request, "X-Demo-Reset-Code");
            List<String> passwords = headers(request, "X-Demo-Access-Key");
            if (session == null || !emptyBody(request) || codes.size() != 1 || passwords.size() != 1
                    || !passwords.get(0).matches("[!-~]{15,128}")) return text(403, "Request denied.");
            synchronized (this.resetLock) {
                String expected = this.resetCode;
                if (expected == null || !this.clock.instant().isBefore(this.resetBefore)
                        || !matches(expected, codes.get(0))) return text(403, "Request denied.");
                this.resetCode = null;
                // A thief of the old password may have created a passkey, which a new password does not remove.
                this.passkeysUnderReview = true;
                this.accountGeneration = java.util.UUID.randomUUID().toString();
                this.password = passwords.get(0);
                this.sessions.endOthers(session);
            }
            return passwordVerified(session);
        });
    }

    @POST("/review/finish") public @NonNull MarshaledResponse finishReview(@NonNull Request request) {
        return admittedResponse(() -> {
            if (admittedDuringReview(request) == null || !emptyBody(request)) return text(403, "Request denied.");
            this.passkeysUnderReview = false;
            return text(200, "Passkey review finished.");
        });
    }

    @POST("/register/start") public @NonNull MarshaledResponse beginRegistration(@NonNull Request request) {
        return admittedResponse(() -> beginRegistrationRoute(request));
    }

    private @NonNull MarshaledResponse beginRegistrationRoute(@NonNull Request request) {
        PasskeySessions.Session session = admitted(request, true);
        if (session == null || !emptyBody(request) || !passwordApproved(request))
            return text(403, "Request denied.");
        return registrationStart(session, WebAuthnRegistrationMode.PASSKEY);
    }

    @POST("/register/security-key/start") public @NonNull MarshaledResponse beginSecurityKey(@NonNull Request request) {
        return admittedResponse(() -> {
            PasskeySessions.Session session = admitted(request, true);
            if (!this.accountInMemory || session == null || !emptyBody(request) || !passwordApproved(request))
                return text(403, "Request denied.");
            return registrationStart(session, WebAuthnRegistrationMode.SECURITY_KEY);
        });
    }

    /** Needs no second password entry: within the last minute this session checked every factor. */
    @POST("/register/upgrade/start") public @NonNull MarshaledResponse beginUpgrade(@NonNull Request request) {
        return admittedResponse(() -> {
            PasskeySessions.Session session = admitted(request, true);
            if (session == null || !emptyBody(request) || !this.sessions.takeUpgrade(session))
                return text(403, "Request denied.");
            return registrationStart(session, WebAuthnRegistrationMode.PASSKEY_UPGRADE);
        });
    }

    private @NonNull MarshaledResponse registrationStart(PasskeySessions.@NonNull Session session,
            @NonNull WebAuthnRegistrationMode mode) {
        WebAuthnRegistrationOptions options = WebAuthnRegistrationOptions
                .withUserHandle(this.accountHandle).userName("demo-account")
                .userDisplayName("Demo Account").mode(mode).build();
        WebAuthnRegistrationRequestResult result = this.relyingParty.beginRegistrationResult(options, session.binding);
        if (result instanceof WebAuthnRegistrationRequestResult.Prepared prepared)
            return json(200, prepared.getRequest().getJson());
        if (result instanceof WebAuthnRegistrationRequestResult.ReconciliationRequired) return reconciliationRequired();
        if (result instanceof WebAuthnRegistrationRequestResult.Indeterminate) return uncertain();
        return result instanceof WebAuthnRegistrationRequestResult.Rejected rejected
                ? rejected("registration start", rejected.getReason(), "Request rejected.")
                : text(503, "Local demo unavailable.");
    }

    @POST("/register/finish") public @NonNull MarshaledResponse finishRegistration(@NonNull Request request) {
        return admittedResponse(() -> finishRegistrationRoute(request));
    }

    private @NonNull MarshaledResponse finishRegistrationRoute(@NonNull Request request) {
        PasskeySessions.Session session = admitted(request, true);
        byte[] body = credentialBody(request);
        String ceremony = ceremonyId(request);
        if (session == null || body == null || ceremony == null) return text(403, "Request denied.");
        WebAuthnRegistrationResult result;
        beginChange();
        try { result = this.relyingParty.completeRegistrationResult(ceremony, body, session.binding); }
        finally { endChange(); }
        if (result instanceof WebAuthnRegistrationResult.Succeeded success) {
            WebAuthnRegistration registration = success.getRegistration();
            byte[] handle = registration.getUserHandle();
            boolean approved;
            try {
                approved = MessageDigest.isEqual(this.accountHandle, handle)
                        && this.namespace.equals(registration.getCredentialNamespace())
                        && this.relyingPartyId.equals(registration.getRelyingPartyId());
            } finally {
                java.util.Arrays.fill(handle, (byte) 0);
            }
            if (!approved) return text(403, "Request denied.");
            CredentialMetadata metadata = CredentialMetadata.from(registration);
            this.credentialMetadata.put(metadata.credentialId(), metadata);
            // Somebody else may have added this with a stolen password, and the browser may have shown nothing, so the
            // owner must hear about every credential outside this browser session. A real application stores this
            // message in the transaction that stores its own credential row.
            this.ownerMail.accept(switch (registration.getMode()) {
                case PASSKEY -> "A passkey was added to your account. "
                        + "If this was not you, reset your password and remove the passkey.";
                case SECURITY_KEY -> "A security key was added to your account. The password alone no longer signs in. "
                        + "If this was not you, contact support now: a password reset also asks for this key.";
                case PASSKEY_UPGRADE -> "A passkey was created for your account after a password sign-in. "
                        + "If this was not you, reset your password and remove the passkey.";
            });
            return text(200, switch (registration.getMode()) {
                case PASSKEY -> "Passkey registered. Provider and sync metadata saved by the application.";
                case SECURITY_KEY -> "Security key added. The password alone no longer signs in.";
                case PASSKEY_UPGRADE -> "Your browser saved a passkey for your next sign-in.";
            });
        }
        if (result instanceof WebAuthnRegistrationResult.ReconciliationRequired) return reconciliationRequired();
        if (result instanceof WebAuthnRegistrationResult.Indeterminate) return uncertain();
        return result instanceof WebAuthnRegistrationResult.Rejected rejected
                ? rejected("registration", rejected.getReason(), "Registration rejected.")
                : text(503, "Local demo unavailable.");
    }

    @POST("/sign-in/start") public @NonNull MarshaledResponse beginSignIn(@NonNull Request request) {
        return admittedResponse(() -> beginSignInRoute(request));
    }

    private @NonNull MarshaledResponse beginSignInRoute(@NonNull Request request) {
        PasskeySessions.Session session = admitted(request, false);
        if (session == null || !emptyBody(request)) return text(403, "Request denied.");
        return authenticationStart(this.relyingParty.beginAuthenticationResult(session.binding));
    }

    @POST("/sign-in/finish") public @NonNull MarshaledResponse finishSignIn(@NonNull Request request) {
        return admittedResponse(() -> finishSignInRoute(request));
    }

    private @NonNull MarshaledResponse finishSignInRoute(@NonNull Request request) {
        PasskeySessions.Session session = admitted(request, false);
        byte[] body = credentialBody(request);
        String ceremony = ceremonyId(request);
        if (session == null || body == null || ceremony == null) return text(403, "Request denied.");
        WebAuthnAuthenticationResult result = this.relyingParty.completeAuthenticationResult(ceremony, body, session.binding);
        if (result instanceof WebAuthnAuthenticationResult.Succeeded success) {
            WebAuthnAuthentication proof = success.getAuthentication();
            if (!MessageDigest.isEqual(this.accountHandle, proof.getUserHandle())
                    || !this.namespace.equals(proof.getCredentialNamespace())
                    || !this.relyingPartyId.equals(proof.getRelyingPartyId()))
                return text(403, "Request denied.");
            updateBackupState(proof.getCredentialId(), proof.isBackupEligible(), proof.isBackedUp());
            // A passkey that was created without user verification is one factor. Ask for the password as well.
            if (proof.isUserVerificationEstablished() && !this.passkeysUnderReview)
                return replaced(() -> this.sessions.rotate(session, true), "Signed in.");
            OperationBinding binding = OperationBinding.fresh();
            String sealedSignIn = this.relyingParty.toSealedSignIn(proof, binding);
            return replaced(() -> this.sessions.awaitPassword(session, sealedSignIn, binding), "Enter your password too.");
        }
        return authenticationFailure(result);
    }

    @POST("/reauth/start") public @NonNull MarshaledResponse beginReauthentication(@NonNull Request request) {
        return admittedResponse(() -> beginReauthenticationRoute(request));
    }

    private @NonNull MarshaledResponse beginReauthenticationRoute(@NonNull Request request) {
        return beginActionRoute(request, PasskeySessions.Action.SENSITIVE);
    }

    @POST("/credentials/self-remove/start") public @NonNull MarshaledResponse beginSelfRemoval(@NonNull Request request) {
        return admittedResponse(() -> beginActionRoute(request, PasskeySessions.Action.SELF_REMOVAL));
    }

    private @NonNull MarshaledResponse beginActionRoute(@NonNull Request request,
            PasskeySessions.@NonNull Action action) {
        PasskeySessions.Session session = admitted(request, true);
        if (session == null || !emptyBody(request)) return text(403, "Request denied.");
        byte[] target = new byte[0];
        if (action == PasskeySessions.Action.SELF_REMOVAL) {
            target = credentialTarget(request);
            if (target == null) return text(403, "Request denied.");
            WebAuthnCredentialListResult listing = this.relyingParty.listCredentialsResult(this.accountHandle);
            if (!(listing instanceof WebAuthnCredentialListResult.Listed listed))
                return text(503, "Local demo unavailable.");
            boolean owned = false;
            for (byte[] candidate : listed.getCredentialIds())
                owned |= MessageDigest.isEqual(target, candidate);
            if (!owned) return text(403, "Request denied.");
        }
        WebAuthnAuthenticationRequestResult result = this.relyingParty.beginReauthenticationResult(
                this.accountHandle, action.purpose, session.binding);
        if (result instanceof WebAuthnAuthenticationRequestResult.Prepared prepared
                && !this.sessions.rememberAction(session, action, target, prepared.getRequest().getCeremonyId()))
            return text(403, "Request denied.");
        return authenticationStart(result);
    }

    @POST("/reauth/finish") public @NonNull MarshaledResponse finishReauthentication(@NonNull Request request) {
        return admittedCompletionResponse(() -> finishActionRoute(request, PasskeySessions.Action.SENSITIVE));
    }

    @POST("/credentials/self-remove/finish") public @NonNull MarshaledResponse finishSelfRemoval(@NonNull Request request) {
        return admittedCompletionResponse(() -> finishActionRoute(request, PasskeySessions.Action.SELF_REMOVAL));
    }

    private @NonNull ActionCompletion finishActionRoute(@NonNull Request request,
            PasskeySessions.@NonNull Action action) {
        PasskeySessions.Session session = admitted(request, true);
        byte[] body = credentialBody(request);
        String ceremony = ceremonyId(request);
        if (session == null || body == null || ceremony == null)
            return ActionCompletion.denied(text(403, "Request denied."));
        PasskeySessions.PendingAction pending = this.sessions.pendingAction(session, action, ceremony).orElse(null);
        if (pending == null) return ActionCompletion.denied(text(403, "Request denied."));
        WebAuthnReauthenticationResult result = this.relyingParty.completeReauthenticationResult(
                this.accountHandle, action.purpose, pending.ceremonyId, body, session.binding);
        if (result instanceof WebAuthnReauthenticationResult.Succeeded success) {
            updateBackupState(success.getReauthentication().getCredentialId(),
                    success.getReauthentication().isBackupEligible(),
                    success.getReauthentication().isBackedUp());
            MarshaledResponse response = text(200, action == PasskeySessions.Action.SENSITIVE
                    ? "Sensitive action approved for one use." : "Credential removal approved for one use.");
            var grant = this.sessions.completeAction(session, pending, success.getReauthentication(), request.getId());
            if (grant.isEmpty()) return ActionCompletion.denied(text(403, "Request denied."));
            try { return new ActionCompletion(response, session, grant.orElseThrow()); }
            catch (Throwable failure) {
                this.sessions.discardApproval(session, grant.orElseThrow());
                throw failure;
            }
        }
        if (result instanceof WebAuthnReauthenticationResult.ReconciliationRequired)
            return ActionCompletion.denied(reconciliationRequired());
        if (result instanceof WebAuthnReauthenticationResult.Indeterminate)
            return ActionCompletion.denied(uncertain());
        return ActionCompletion.denied(result instanceof WebAuthnReauthenticationResult.Rejected rejected
                ? rejected("reauthentication", rejected.getReason(), "Authentication rejected.")
                : text(503, "Local demo unavailable."));
    }

    private record ActionCompletion(@NonNull MarshaledResponse response,
            PasskeySessions.@Nullable Session owner, PasskeySessions.@Nullable AuthorizedAction grant) {
        static @NonNull ActionCompletion denied(@NonNull MarshaledResponse response) {
            return new ActionCompletion(response, null, null);
        }
        @Override public @NonNull String toString() { return "PasskeyActionCompletion{<redacted>}"; }
    }

    private @NonNull MarshaledResponse admittedCompletionResponse(@NonNull Supplier<@NonNull ActionCompletion> action) {
        if (!this.admissionOpen.get()) return text(503, "Local demo unavailable.");
        WebAuthnRecoveryGate.Permit permit;
        try { permit = this.admissionGate.acquire(Duration.ofSeconds(15)); }
        catch (RuntimeException unavailable) { return text(503, "Local demo unavailable."); }
        if (permit == null) return text(503, "Local demo unavailable.");
        ActionCompletion completed = null;
        boolean admitted = false;
        try {
            try (permit) {
                if (!current(permit)) return text(503, "Local demo unavailable.");
                completed = action.get();
                if (!current(permit)) return text(503, "Local demo unavailable.");
            }
            if (!this.admissionOpen.get() || Thread.currentThread().isInterrupted())
                return text(503, "Local demo unavailable.");
            PasskeySessions.Session owner = completed.owner();
            PasskeySessions.AuthorizedAction grant = completed.grant();
            if (owner != null && grant != null && !this.sessions.publishable(owner, grant))
                return text(503, "Local demo unavailable.");
            if (!this.admissionOpen.get() || Thread.currentThread().isInterrupted())
                return text(503, "Local demo unavailable.");
            admitted = true;
            return completed.response();
        } catch (RuntimeException unavailable) {
            return text(503, "Local demo unavailable.");
        } finally {
            if (!admitted && completed != null) {
                PasskeySessions.Session owner = completed.owner();
                PasskeySessions.AuthorizedAction grant = completed.grant();
                if (owner != null && grant != null) this.sessions.discardApproval(owner, grant);
            }
        }
    }

    private record PublicationId(@NonNull Object owner, long value) {
        @Override public @NonNull String toString() { return "PasskeyPublicationId{<redacted>}"; }
    }

    @NonNull Object requestId(@NonNull Request request) {
        return new PublicationId(this.publicationOwner, this.requestIds.updateAndGet(value -> Math.incrementExact(value)));
    }

    void responseWriteFailed(@NonNull Request request) {
        this.sessions.discardUnwrittenApproval(request.getId());
    }

    @POST("/sensitive") public @NonNull MarshaledResponse sensitiveAction(@NonNull Request request) {
        return admittedResponse(() -> sensitiveActionRoute(request));
    }

    private @NonNull MarshaledResponse sensitiveActionRoute(@NonNull Request request) {
        PasskeySessions.Session session = admitted(request, true);
        if (session == null || !emptyBody(request) || !this.sessions.consumeAction(session, PasskeySessions.Action.SENSITIVE, new byte[0]))
            return text(403, "Request denied.");
        return text(200, "Demo sensitive action completed.");
    }

    @POST("/credentials/list") public @NonNull MarshaledResponse listCredentials(@NonNull Request request) {
        return admittedResponse(() -> listCredentialsRoute(request, this::credentials));
    }

    @NonNull WebAuthnCredentialListResult credentials() {
        return this.relyingParty.listCredentialsResult(this.accountHandle);
    }

    @NonNull MarshaledResponse listCredentialsRoute(@NonNull Request request,
            @NonNull Supplier<@NonNull WebAuthnCredentialListResult> read) {
        PasskeySessions.Session session = admittedDuringReview(request);
        if (session == null || !emptyBody(request)) return text(403, "Request denied.");
        List<String> signal = headers(request, "X-Passkey-Signal");
        long version;
        synchronized (this.signalLock) {
            if (!signal.isEmpty() && (!this.accountInMemory || this.passkeysUnderReview || this.changes != 0
                    || signal.size() != 1 || !List.of("review", "details", "removal").contains(signal.get(0))))
                return text(403, "Request denied.");
            version = this.revision;
        }
        WebAuthnCredentialListResult result = read.get();
        if (!(result instanceof WebAuthnCredentialListResult.Listed listed))
            return text(503, "Local demo unavailable.");
        List<JsonValue> ids = new ArrayList<>();
        List<JsonValue> credentials = new ArrayList<>();
        for (byte[] id : listed.getCredentialIds()) {
            String value = Base64.getUrlEncoder().withoutPadding().encodeToString(id);
            ids.add(JsonString.fromValue(value));
            CredentialMetadata metadata = this.credentialMetadata.get(value);
            credentials.add(metadata == null
                    ? JsonObject.builder().put("credentialId", value).put("metadataAvailable", false).build()
                    : metadata.json());
        }
        var body = JsonObject.builder().put("credentialIds", JsonArray.fromElements(ids));
        if (signal.isEmpty()) return json(200, body.put("credentials", JsonArray.fromElements(credentials)).build().toJson());
        synchronized (this.signalLock) {
            if (this.changes != 0 || version != this.revision || !this.sessions.current(session) || this.passkeysUnderReview)
                return text(409, "Review again.");
            body.put("complete", true).put("count", (long) ids.size()).put("userId", encodedHandle())
                    .put("rpId", this.relyingPartyId).put("context", session.signalContext)
                    .put("generation", this.accountGeneration).put("revision", Long.toString(version));
            if (signal.get(0).equals("details")) body.put("name", "demo-account").put("displayName", "Demo Account");
            if (signal.get(0).equals("removal")) {
                if (this.lastRemoval == null || !session.signalContext.equals(this.removalContext)) return text(409, "Review again.");
                body.put("removed", this.lastRemoval);
            }
            return json(200, body.build().toJson());
        }
    }

    @POST("/credentials/self-remove") public @NonNull MarshaledResponse selfRemoveCredential(@NonNull Request request) {
        return admittedResponse(() -> {
            PasskeySessions.Session session = admitted(request, true);
            byte[] target = credentialTarget(request);
            if (session == null || target == null || !emptyBody(request)
                    || !this.sessions.consumeAction(session, PasskeySessions.Action.SELF_REMOVAL, target))
                return text(403, "Request denied.");
            return removeAndRecord(session, target);
        });
    }

    private static byte @Nullable [] credentialTarget(@NonNull Request request) {
        List<String> values = headers(request, "X-Credential-Id");
        return values.size() == 1 ? decodeId(values.get(0)) : null;
    }

    @POST("/credentials/remove") public @NonNull MarshaledResponse removeCredential(@NonNull Request request) {
        return admittedResponse(() -> removeCredentialRoute(request));
    }

    private @NonNull MarshaledResponse removeCredentialRoute(@NonNull Request request) {
        PasskeySessions.Session session = admittedDuringReview(request);
        // During the review every session has just proved the new password and the second factor.
        if (session == null || !emptyBody(request) || !this.passkeysUnderReview && !passwordApproved(request))
            return text(403, "Request denied.");
        List<String> values = headers(request, "X-Credential-Id");
        if (values.size() != 1) return text(403, "Request denied.");
        byte[] id = decodeId(values.get(0));
        if (id == null) return text(403, "Request denied.");
        return removeAndRecord(session, id);
    }

    private @NonNull MarshaledResponse removeAndRecord(PasskeySessions.@NonNull Session session, byte @NonNull [] id) {
        beginChange();
        try {
            var result = this.relyingParty.removeCredentialResult(this.accountHandle, id);
            synchronized (this.signalLock) {
                if (result instanceof WebAuthnCredentialRemovalResult.Removed && this.changes == 1) {
                    this.removalContext = session.signalContext;
                    this.lastRemoval = Base64.getUrlEncoder().withoutPadding().encodeToString(id);
                }
            }
            return removalResponse(result, id);
        } finally { endChange(); }
    }

    private @NonNull MarshaledResponse removalResponse(@NonNull WebAuthnCredentialRemovalResult result,
            byte @NonNull [] credentialId) {
        if (result instanceof WebAuthnCredentialRemovalResult.Removed) {
            this.credentialMetadata.remove(Base64.getUrlEncoder().withoutPadding().encodeToString(credentialId));
            return text(200, "Passkey removed.");
        }
        if (result instanceof WebAuthnCredentialRemovalResult.ReconciliationRequired) return reconciliationRequired();
        if (result instanceof WebAuthnCredentialRemovalResult.Indeterminate) return uncertain();
        return result instanceof WebAuthnCredentialRemovalResult.Unavailable
                ? text(503, "Local demo unavailable.") : text(404, "Passkey not found.");
    }

    private void updateBackupState(byte @NonNull [] credentialId, boolean backupEligible,
            boolean backedUp) {
        String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(credentialId);
        java.util.Arrays.fill(credentialId, (byte) 0);
        this.credentialMetadata.computeIfPresent(encoded,
                (key, current) -> current.withBackupState(backupEligible, backedUp));
    }

    @POST("/logout") public @NonNull MarshaledResponse logout(@NonNull Request request) {
        return admittedResponse(() -> logoutRoute(request));
    }

    private @NonNull MarshaledResponse logoutRoute(@NonNull Request request) {
        PasskeySessions.Session session = admittedDuringReview(request);
        if (session == null || !emptyBody(request)) return text(403, "Request denied.");
        return replaced(() -> this.sessions.rotate(session, false), "Signed out.");
    }

    private @NonNull MarshaledResponse admittedResponse(
            @NonNull Supplier<@NonNull MarshaledResponse> action) {
        if (!this.admissionOpen.get()) return text(503, "Local demo unavailable.");
        WebAuthnRecoveryGate.Permit permit;
        try {
            permit = this.admissionGate.acquire(Duration.ofSeconds(15));
        } catch (RuntimeException unavailable) {
            return text(503, "Local demo unavailable.");
        }
        if (permit == null) return text(503, "Local demo unavailable.");
        try (permit) {
            if (!current(permit)) return text(503, "Local demo unavailable.");
            MarshaledResponse result = action.get();
            return current(permit) ? result : text(503, "Local demo unavailable.");
        }
    }

    private boolean current(WebAuthnRecoveryGate.@NonNull Permit permit) {
        try {
            return this.admissionOpen.get() && permit.isCurrent();
        } catch (RuntimeException unavailable) {
            return false;
        }
    }

    private @NonNull MarshaledResponse authenticationStart(@NonNull WebAuthnAuthenticationRequestResult result) {
        if (result instanceof WebAuthnAuthenticationRequestResult.Prepared prepared)
            return json(200, prepared.getRequest().getJson());
        if (result instanceof WebAuthnAuthenticationRequestResult.ReconciliationRequired) return reconciliationRequired();
        if (result instanceof WebAuthnAuthenticationRequestResult.Indeterminate) return uncertain();
        return result instanceof WebAuthnAuthenticationRequestResult.Rejected rejected
                ? rejected("authentication start", rejected.getReason(), "Request rejected.")
                : text(503, "Local demo unavailable.");
    }

    private @NonNull MarshaledResponse authenticationFailure(@NonNull WebAuthnAuthenticationResult result) {
        if (result instanceof WebAuthnAuthenticationResult.ReconciliationRequired) return reconciliationRequired();
        if (result instanceof WebAuthnAuthenticationResult.Indeterminate) return uncertain();
        return result instanceof WebAuthnAuthenticationResult.Rejected rejected
                ? rejected("sign-in", rejected.getReason(), "Authentication rejected.")
                : text(503, "Local demo unavailable.");
    }

    // This demo owns just one account. Suspending it stops admission for the life of this instance.
    void suspendAccount() {
        this.admissionOpen.set(false);
        synchronized (this.signalLock) {
            this.revision++;
            this.lastRemoval = null;
            this.removalContext = null;
        }
    }

    private @NonNull MarshaledResponse reconciliationRequired() {
        this.admissionOpen.set(false);
        return text(503, "Local demo unavailable.");
    }

    private @NonNull MarshaledResponse uncertain() {
        this.admissionOpen.set(false);
        return text(503, "Local demo unavailable.");
    }

    /** Every step of a sign-in gets a new session cookie, CSRF token and ceremony binding. */
    private @NonNull MarshaledResponse replaced(@NonNull Supplier<PasskeySessions.@NonNull Session> change,
            @NonNull String message) {
        try {
            PasskeySessions.Session next = change.get();
            return text(200, message).copy()
                    .cookies(List.of(this.sessions.cookie(next))).finish();
        } catch (IllegalStateException expired) {
            return text(403, "Request denied.");
        }
    }

    private @NonNull String step(PasskeySessions.@NonNull Session session) {
        if (session.authenticated) return this.passkeysUnderReview ? "review" : "account";
        return session.passwordVerified ? "second-factor" : session.sealedSignIn != null ? "password" : "login";
    }

    /** An account page waits for the passkey review; only the routes that the review needs use the method below. */
    private PasskeySessions.@Nullable Session admitted(@NonNull Request request, boolean authenticated) {
        return authenticated && this.passkeysUnderReview ? null : admittedSession(request, authenticated);
    }

    private PasskeySessions.@Nullable Session admittedDuringReview(@NonNull Request request) {
        return admittedSession(request, true);
    }

    private PasskeySessions.@Nullable Session admittedSession(@NonNull Request request,
            boolean authenticated) {
        if (!this.admissionOpen.get() || !sameOrigin(request) || request.isContentTooLarge()
                || request.getRawQuery().isPresent() || !headers(request, "Content-Encoding").isEmpty()) return null;
        PasskeySessions.Session session = this.sessions.find(request).orElse(null);
        if (session == null || session.authenticated != authenticated || !this.sessions.current(session)) return null;
        List<String> tokens = headers(request, "X-CSRF-Token");
        return tokens.size() == 1 && matches(session.csrf, tokens.get(0)) ? session : null;
    }

    private boolean passwordApproved(@NonNull Request request) {
        List<String> supplied = headers(request, "X-Demo-Access-Key");
        return supplied.size() == 1 && matches(this.password, supplied.get(0));
    }

    private boolean host(@NonNull Request request) {
        return headers(request, "Host").equals(List.of(this.authority));
    }

    private boolean sameOrigin(@NonNull Request request) {
        return host(request) && SokletBrowserRequestOrigins.browserRequestOriginResultFor(
                this.browserOriginPolicy, request) instanceof BrowserRequestOriginResult.Allowed;
    }

    private static boolean emptyBody(@NonNull Request request) {
        return request.getBody().orElseGet(() -> new byte[0]).length == 0;
    }

    private static byte @Nullable [] credentialBody(@NonNull Request request) {
        List<String> types = headers(request, "Content-Type");
        byte[] body = request.getBody().orElseGet(() -> new byte[0]);
        return types.equals(List.of("application/json")) && body.length > 0 && body.length <= 65_536
                ? body : null;
    }

    private static @Nullable String ceremonyId(@NonNull Request request) {
        List<String> ids = headers(request, "X-Ceremony-Id");
        return ids.size() == 1 && ids.get(0).matches("[A-Za-z0-9_-]{43}") ? ids.get(0) : null;
    }

    private static byte @Nullable [] decodeId(@NonNull String encoded) {
        if (!encoded.matches("[A-Za-z0-9_-]{2,1364}")) return null;
        try {
            byte[] id = Base64.getUrlDecoder().decode(encoded);
            return id.length >= 1 && id.length <= 1023
                    && Base64.getUrlEncoder().withoutPadding().encodeToString(id).equals(encoded) ? id : null;
        } catch (IllegalArgumentException malformed) {
            return null;
        }
    }

    static @NonNull List<@NonNull String> headers(@NonNull Request request, @NonNull String name) {
        return request.getHeaders().entrySet().stream().filter(entry -> entry.getKey().equalsIgnoreCase(name))
                .flatMap(entry -> entry.getValue().stream()).toList();
    }

    private static boolean matches(@NonNull String expected, @Nullable String supplied) {
        return supplied != null && supplied.length() == expected.length()
                && MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),
                supplied.getBytes(StandardCharsets.US_ASCII));
    }

    /** Keeps the reason in the server log. Sent to the browser, it could reveal whether a credential or account exists. */
    private static @NonNull MarshaledResponse rejected(@NonNull String operation,
            @NonNull WebAuthnRejectionReason reason, @NonNull String browserText) {
        System.err.println("Passkey " + operation + " rejected: " + reason);
        return text(400, browserText);
    }

    private static @NonNull MarshaledResponse json(int status, @NonNull String body) {
        return response(status, "application/json; charset=UTF-8", body.getBytes(StandardCharsets.UTF_8));
    }

    private static @NonNull MarshaledResponse text(int status, @NonNull String body) {
        return response(status, "text/plain; charset=UTF-8", body.getBytes(StandardCharsets.UTF_8));
    }

    private static @NonNull MarshaledResponse response(int status, @NonNull String type,
            byte @NonNull [] body) {
        return MarshaledResponse.withStatusCode(status).headers(Map.of(
                "Content-Type", List.of(type), "Cache-Control", List.of("private, no-store"),
                "Pragma", List.of("no-cache"), "Referrer-Policy", List.of("no-referrer"),
                "X-Content-Type-Options", List.of("nosniff"), "Content-Security-Policy", List.of(CSP)))
                .body(body).build();
    }
}
