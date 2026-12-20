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

package com.revetsec.webauthn;

import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.ConfigurationDiagnostic;
import com.revetsec.OperationBinding;
import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.webauthn.WebAuthnEngine;
import com.revetsec.internal.webauthn.WebAuthnOrigins;
import com.revetsec.internal.webauthn.WebAuthnSignInSealer;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * Immutable WebAuthn relying party for discoverable, user-verified passkeys, and for security keys as a second factor.
 * The app owns account approval, sessions, CSRF, durable storage, and the external recovery
 * barrier. Only confirmed, admitted store transitions can produce a browser request or proof.
 * Construction performs no application callback or storage I/O.
 * <p>
 * Submit the browser's unmodified {@code PublicKeyCredential.toJSON()} output. Registration asks for
 * a discoverable credential and for the {@code credProps} result that reports whether one was
 * created. Safari and browsers on iPhone and iPad do not return that report, and others can omit it,
 * so {@code clientExtensionResults}, {@code credProps} and {@code rk} may each be absent. A passkey
 * registration with {@code rk: false} is rejected, because sign-in sends no credential list and could
 * never use that credential. A successful registration therefore does not say that the credential is
 * discoverable; a completed sign-in shows that it can be used without a credential list.
 * <p>
 * Each completion method accepts only the ceremony that its own begin method started, for the same
 * account and action where there is one. Anything else is rejected before the response is read, and
 * that ceremony stays pending. {@link WebAuthnRegistrationMode} describes the three registrations.
 * Every use of a registered credential requires user presence. Only a second factor is accepted without
 * user verification.
 * <p>
 * Sign-in, reauthentication and second factor request no client extensions. They reject an {@code appid} result
 * other than {@code false}, which Safari can add for a hardware security key. Any other extension
 * result that was not requested is ignored in every ceremony; extension results are unsigned and are
 * never evidence. The signed RP ID hash must always match the RP ID.
 * Browser/provider compatibility and origin support require the documented profile checks.
 *
 * @since 1.0.0
 */
@ThreadSafe
public final class WebAuthnRelyingParty {
    private static final @NonNull WebAuthnSettings DEFAULT_SETTINGS = WebAuthnSettings.builder().build();

    private final @NonNull String relyingPartyId;
    private final @NonNull String relyingPartyName;
    private final @NonNull String credentialNamespace;
    private final @NonNull WebAuthnSettings settings;
    private final @NonNull WebAuthnEngine engine;
    private final @NonNull WebAuthnSignInSealer signInSealer;

    private WebAuthnRelyingParty(@NonNull Builder builder) {
        this.relyingPartyId = builder.relyingPartyId;
        this.relyingPartyName = requireNonNull(builder.relyingPartyName, "relyingPartyName");
        this.credentialNamespace = requireNonNull(builder.credentialNamespace, "credentialNamespace");
        this.settings = builder.settings == null ? DEFAULT_SETTINGS : builder.settings;
        Set<String> origins = requireNonNull(builder.allowedOrigins, "allowedOrigins");
        StateSealer sealer = requireNonNull(builder.stateSealer, "stateSealer");
        this.engine = new WebAuthnEngine(this.credentialNamespace, this.relyingPartyId,
                origins, requireNonNull(builder.store, "store"), sealer,
                requireNonNull(builder.recoveryGate, "recoveryGate"), builder.clock,
                this.settings);
        this.signInSealer = new WebAuthnSignInSealer(this.credentialNamespace, this.relyingPartyId, sealer,
                builder.clock);
    }

    /** Starts trusted RP configuration. The ID must be canonical lower-case DNS with at least
     * two labels. The application must select a registrable domain it controls. For development on
     * this computer use {@link #withLocalhostForDevelopment()}.
     * @param relyingPartyId trusted RP ID
     * @return builder
     * @since 1.0.0 */
    @CheckReturnValue public static @NonNull Builder withRelyingPartyId(@NonNull String relyingPartyId) {
        if (WebAuthnOrigins.LOCALHOST.equals(requireNonNull(relyingPartyId)))
            throw new IllegalArgumentException("Use withLocalhostForDevelopment for localhost");
        WebAuthnStoreKey.forNamespaceClock("main", relyingPartyId);
        return new Builder(relyingPartyId);
    }

    /** Starts configuration for development on this computer, with the RP ID {@code localhost}.
     * {@link Builder#allowedOrigins} then accepts {@code http://localhost} with or without a port, for example
     * {@code http://localhost:8080}, and the same host over HTTPS. It accepts no subdomain of localhost, no
     * loopback address and no other host, so this relying party cannot serve a real site. Every ceremony
     * check stays the same. Open the page at {@code localhost}, not at {@code 127.0.0.1}. A passkey
     * created here belongs to {@code localhost} and never works for a real RP ID; its records have other
     * store addresses than those of any real RP ID.
     * @return builder
     * @since 1.2.0 */
    @CheckReturnValue public static @NonNull Builder withLocalhostForDevelopment() {
        return new Builder(WebAuthnOrigins.LOCALHOST);
    }

    /** Creates and commits account-approved enrollment options in an expiring ceremony.
     * An absent account fence remains absent until the first credential completion atomically
     * establishes its active fence and index. An existing disabled fence remains disabled. An account
     * that already has as many credentials as the settings allow is rejected with
     * {@link WebAuthnRejectionReason#CREDENTIAL_LIMIT_REACHED}.
     * @param options approved account display data and handle, and the registration mode
     * @param browserBinding application-held random browser-session binding
     * @return a committed browser request or fixed failure
     * @since 1.0.0 */
    @CheckReturnValue public @NonNull WebAuthnRegistrationRequestResult beginRegistrationResult(
            @NonNull WebAuthnRegistrationOptions options, @NonNull OperationBinding browserBinding) {
        return beginRegistrationResult(options, requireNonNull(browserBinding).toSecretString());
    }
    @CheckReturnValue @NonNull WebAuthnRegistrationRequestResult beginRegistrationResult(
            @NonNull WebAuthnRegistrationOptions options, @NonNull String browserBinding) {
        requireNonNull(options);
        byte[] binding = parseBinding(browserBinding);
        WebAuthnEngine.Start start = this.engine.beginRegistration(
                options.getMode(), options.getUserHandle(), binding);
        return switch (start.status()) {
            case PREPARED -> WebAuthnRegistrationRequestResult.prepared(
                    registrationRequest(requireNonNull(start.request()), options));
            case REJECTED -> WebAuthnRegistrationRequestResult.rejected(requireNonNull(start.reason()));
            case UNAVAILABLE -> WebAuthnRegistrationRequestResult.unavailable();
            case INDETERMINATE -> WebAuthnRegistrationRequestResult.indeterminate();
            case RECONCILIATION_REQUIRED -> WebAuthnRegistrationRequestResult.reconciliationRequired();
            case SUCCEEDED -> throw new IllegalStateException("Invalid begin outcome");
        };
    }

    /** Creates and commits discoverable sign-in options, without an allowCredentials list.
     * @param browserBinding application-held random browser-session binding
     * @return a committed browser request or fixed failure
     * @since 1.0.0 */
    @CheckReturnValue public @NonNull WebAuthnAuthenticationRequestResult beginAuthenticationResult(
            @NonNull OperationBinding browserBinding) {
        return beginAuthenticationResult(requireNonNull(browserBinding).toSecretString());
    }
    @CheckReturnValue @NonNull WebAuthnAuthenticationRequestResult beginAuthenticationResult(
            @NonNull String browserBinding) {
        WebAuthnEngine.Start start = this.engine.beginAuthentication(parseBinding(browserBinding));
        return authenticationRequestResult(start, false);
    }

    /** Creates account-pinned reauthentication options for a specific sensitive action.
     * @param expectedUserHandle app-approved account handle
     * @param actionPurpose bounded application action label
     * @param browserBinding application-held random browser-session binding
     * @return a committed browser request or fixed failure
     * @since 1.0.0 */
    @CheckReturnValue public @NonNull WebAuthnAuthenticationRequestResult beginReauthenticationResult(
            byte @NonNull [] expectedUserHandle, @NonNull String actionPurpose,
            @NonNull OperationBinding browserBinding) {
        return beginReauthenticationResult(expectedUserHandle, actionPurpose,
                requireNonNull(browserBinding).toSecretString());
    }
    @CheckReturnValue @NonNull WebAuthnAuthenticationRequestResult beginReauthenticationResult(
            byte @NonNull [] expectedUserHandle, @NonNull String actionPurpose,
            @NonNull String browserBinding) {
        WebAuthnStoreKey.forAccountFence(this.credentialNamespace, this.relyingPartyId,
                requireNonNull(expectedUserHandle));
        validateActionPurpose(actionPurpose);
        byte[] binding = parseBinding(browserBinding);
        return authenticationRequestResult(this.engine.beginReauthentication(
                expectedUserHandle.clone(), actionPurpose, binding), false);
    }

    /** Creates options for a second factor of an account whose first factor the application has just verified. The
     * request names every credential of the account, so call this only after a correct password, never to
     * answer whether an account exists. An account without a credential is rejected with
     * {@link WebAuthnRejectionReason#CREDENTIAL_UNKNOWN}. A credential of any
     * {@link WebAuthnRegistrationMode} can be the second factor. The response needs user presence but not
     * user verification.
     * <p>
     * If the first factor was a passkey, use {@link #beginSecondFactorResult(String, OperationBinding)} instead.
     * This method cannot know which passkey that was and would accept it a second time.
     * @param verifiedUserHandle handle of the account whose first factor was verified
     * @param browserBinding application-held random browser-session binding
     * @return a committed browser request or fixed failure
     * @since 1.2.0 */
    @CheckReturnValue public @NonNull WebAuthnAuthenticationRequestResult beginSecondFactorResult(
            byte @NonNull [] verifiedUserHandle, @NonNull OperationBinding browserBinding) {
        WebAuthnEngine.Start start = this.engine.beginSecondFactor(requireNonNull(verifiedUserHandle).clone(),
                null, parseBinding(requireNonNull(browserBinding).toSecretString()));
        return authenticationRequestResult(start, true);
    }

    /** Seals a passkey sign-in that waits for another factor, so that the application can keep it until a later
     * request, on any node. Use it when {@link WebAuthnAuthentication#isUserVerificationEstablished()} is
     * {@code false}, or when the application itself asks for another factor.
     * <p>
     * Store the value, the browser binding and the account in the application's own pending sign-in, where the browser
     * can neither read nor change them: in session storage on the server, or together in one cookie that the
     * application seals with {@link StateSealer#seal}. A plain {@code HttpOnly} cookie may hold the value, but never the
     * binding or the account, because the user can edit it.
     * <p>
     * The value is not a signed-in session, and nothing turns it back into a {@link WebAuthnAuthentication}. It only
     * finishes this sign-in, through {@link #establishUserVerificationResult},
     * {@link #beginSecondFactorResult(String, OperationBinding)} and
     * {@link #completeSecondFactorResult(String, String, byte[], OperationBinding)}. They reject it with
     * {@link WebAuthnRejectionReason#SIGN_IN_NOT_PENDING} ten minutes after the sign-in, however often it was sealed,
     * and with another browser binding, namespace, RP ID or sealing key. Nodes whose clocks differ can change that time
     * by up to six seconds, including rounding.
     * <p>
     * Until then the value can be used again, so those methods also check the account and the passkey in the
     * store. If the application replaces its browser session after the passkey step, pass the binding of the new
     * session. Keep the value and the binding out of logs, and delete both when the sign-in ends.
     * @param signIn the sign-in that this relying party returned
     * @param browserBinding application-held random browser-session binding, unchanged until the sign-in ends
     * @return the sealed sign-in, in base64url
     * @throws IllegalArgumentException if the sign-in belongs to another namespace or RP ID, or if its long credential
     * ID does not fit a {@link StateSealer} with a small maximum sealed length
     * @since 1.2.0 */
    @CheckReturnValue public @NonNull String toSealedSignIn(@NonNull WebAuthnAuthentication signIn,
            @NonNull OperationBinding browserBinding) {
        if (!requireNonNull(signIn).getCredentialNamespace().equals(this.credentialNamespace)
                || !signIn.getRelyingPartyId().equals(this.relyingPartyId))
            throw new IllegalArgumentException("The sign-in belongs to another relying party");
        return this.signInSealer.seal(signIn.signedInAt(), signIn.getUserHandle(), signIn.getCredentialId(),
                parseBinding(requireNonNull(browserBinding).toSecretString()));
    }

    /** Creates options for a second factor after a passkey sign-in, for example a security key when
     * {@link WebAuthnAuthentication#isUserVerificationEstablished()} is {@code false}. The request names every
     * credential of the account except the passkey of that sign-in. An account without another credential is
     * rejected with {@link WebAuthnRejectionReason#CREDENTIAL_UNKNOWN}; ask for a password or a TOTP code then.
     * If the passkey was removed after the sign-in, the result is {@link WebAuthnRejectionReason#CREDENTIAL_REMOVED}.
     * The response needs user presence but not user verification.
     * @param sealedSignIn the value of {@link #toSealedSignIn}
     * @param browserBinding the binding that sealed it
     * @return a committed browser request or fixed failure
     * @since 1.2.0 */
    @CheckReturnValue public @NonNull WebAuthnAuthenticationRequestResult beginSecondFactorResult(
            @NonNull String sealedSignIn, @NonNull OperationBinding browserBinding) {
        byte[] binding = parseBinding(requireNonNull(browserBinding).toSecretString());
        WebAuthnSignInSealer.SignIn signIn = this.signInSealer.open(requireNonNull(sealedSignIn), binding);
        if (signIn == null)
            return WebAuthnAuthenticationRequestResult.rejected(WebAuthnRejectionReason.SIGN_IN_NOT_PENDING);
        return authenticationRequestResult(this.engine.beginSecondFactor(
                signIn.userHandle(), signIn.credentialId(), binding), true);
    }

    /** Consumes a raw browser registration response under its single-use ceremony. Every
     * {@link WebAuthnRegistrationMode} completes here; {@link WebAuthnRegistration#getMode()} returns the one
     * that the application chose.
     * @param ceremonyId opaque request handle
     * @param responseBody browser {@code PublicKeyCredential.toJSON()} bytes
     * @param browserBinding application-held browser-session binding
     * @return verified registration only after a confirmed admitted write
     * @since 1.0.0 */
    @CheckReturnValue public @NonNull WebAuthnRegistrationResult completeRegistrationResult(
            @NonNull String ceremonyId, byte @NonNull [] responseBody,
            @NonNull OperationBinding browserBinding) {
        return completeRegistrationResult(ceremonyId, responseBody,
                requireNonNull(browserBinding).toSecretString());
    }
    @CheckReturnValue @NonNull WebAuthnRegistrationResult completeRegistrationResult(
            @NonNull String ceremonyId, byte @NonNull [] responseBody,
            @NonNull String browserBinding) {
        requireNonNull(ceremonyId);
        requireNonNull(responseBody);
        byte[] binding = parseBinding(browserBinding);
        byte[] id = parseCeremonyId(ceremonyId);
        if (id == null) return WebAuthnRegistrationResult.rejected(WebAuthnRejectionReason.CEREMONY_NOT_PENDING);
        if (responseBody.length == 0 || responseBody.length > this.settings.getMaximumResponseBodyBytes())
            return WebAuthnRegistrationResult.rejected(WebAuthnRejectionReason.MALFORMED_RESPONSE);
        WebAuthnEngine.Finish finished = this.engine.completeRegistration(id, binding, responseBody);
        return switch (finished.status()) {
            case SUCCEEDED -> {
                WebAuthnEngine.Verified verified = requireNonNull(finished.verified());
                yield WebAuthnRegistrationResult.succeeded(new WebAuthnRegistration(
                        requireNonNull(verified.mode()), this.credentialNamespace, this.relyingPartyId,
                        verified.userHandle(), verified.credentialId(), requireNonNull(verified.aaguid()),
                        verified.backupEligible(), verified.backedUp(),
                        verified.userVerified()));
            }
            case REJECTED -> WebAuthnRegistrationResult.rejected(requireNonNull(finished.reason()));
            case UNAVAILABLE -> WebAuthnRegistrationResult.unavailable();
            case INDETERMINATE -> WebAuthnRegistrationResult.indeterminate();
            case RECONCILIATION_REQUIRED -> WebAuthnRegistrationResult.reconciliationRequired();
            case PREPARED -> throw new IllegalStateException("Invalid completion outcome");
        };
    }

    /** Consumes a raw browser sign-in response. It accepts only a ceremony that
     * {@link #beginAuthenticationResult} started, and requires user presence and user verification. Check
     * {@link WebAuthnAuthentication#isUserVerificationEstablished()} before creating a full session.
     * @param ceremonyId opaque request handle
     * @param responseBody browser {@code PublicKeyCredential.toJSON()} bytes
     * @param browserBinding application-held browser-session binding
     * @return verified authentication only after a confirmed admitted write
     * @since 1.0.0 */
    @CheckReturnValue public @NonNull WebAuthnAuthenticationResult completeAuthenticationResult(
            @NonNull String ceremonyId, byte @NonNull [] responseBody,
            @NonNull OperationBinding browserBinding) {
        return completeAuthenticationResult(ceremonyId, responseBody,
                requireNonNull(browserBinding).toSecretString());
    }
    @CheckReturnValue @NonNull WebAuthnAuthenticationResult completeAuthenticationResult(
            @NonNull String ceremonyId, byte @NonNull [] responseBody,
            @NonNull String browserBinding) {
        requireNonNull(ceremonyId);
        requireNonNull(responseBody);
        byte[] binding = parseBinding(browserBinding);
        byte[] id = parseCeremonyId(ceremonyId);
        if (id == null) return WebAuthnAuthenticationResult.rejected(WebAuthnRejectionReason.CEREMONY_NOT_PENDING);
        if (responseBody.length == 0 || responseBody.length > this.settings.getMaximumResponseBodyBytes())
            return WebAuthnAuthenticationResult.rejected(WebAuthnRejectionReason.MALFORMED_RESPONSE);
        WebAuthnEngine.Finish finished = this.engine.completeAuthentication(id, binding, responseBody);
        return switch (finished.status()) {
            case SUCCEEDED -> {
                WebAuthnEngine.Verified verified = requireNonNull(finished.verified());
                yield WebAuthnAuthenticationResult.succeeded(new WebAuthnAuthentication(
                        this.credentialNamespace, this.relyingPartyId, verified.userHandle(),
                        verified.credentialId(), verified.backupEligible(), verified.backedUp(),
                        verified.userVerificationEstablished(), verified.committedAt()));
            }
            case REJECTED -> WebAuthnAuthenticationResult.rejected(requireNonNull(finished.reason()));
            case UNAVAILABLE -> WebAuthnAuthenticationResult.unavailable();
            case INDETERMINATE -> WebAuthnAuthenticationResult.indeterminate();
            case RECONCILIATION_REQUIRED -> WebAuthnAuthenticationResult.reconciliationRequired();
            case PREPARED -> throw new IllegalStateException("Invalid completion outcome");
        };
    }

    /** Completes a sensitive action only for the expected account and action purpose. A
     * sign-in or second-factor ceremony, or a reauthentication for another account or purpose,
     * is rejected and stays pending. A passkey whose user verification is not established is
     * rejected with {@link WebAuthnRejectionReason#USER_VERIFICATION_NOT_ESTABLISHED}. The
     * application still authorizes the current browser session and consumes its own one-use
     * action before applying the operation. The exact completed ceremony ID is included in the
     * restricted proof so the application can match its original pending action.
     * @param expectedUserHandle app-approved current account handle
     * @param actionPurpose app-approved action label used when beginning reauthentication
     * @param ceremonyId opaque request handle
     * @param responseBody browser {@code PublicKeyCredential.toJSON()} bytes
     * @param browserBinding application-held browser-session binding
     * @return a matching restricted reauthentication proof or fixed failure
     * @since 1.0.0 */
    @CheckReturnValue public @NonNull WebAuthnReauthenticationResult completeReauthenticationResult(
            byte @NonNull [] expectedUserHandle, @NonNull String actionPurpose,
            @NonNull String ceremonyId, byte @NonNull [] responseBody,
            @NonNull OperationBinding browserBinding) {
        return completeReauthenticationResult(expectedUserHandle, actionPurpose, ceremonyId, responseBody,
                requireNonNull(browserBinding).toSecretString());
    }
    @CheckReturnValue @NonNull WebAuthnReauthenticationResult completeReauthenticationResult(
            byte @NonNull [] expectedUserHandle, @NonNull String actionPurpose,
            @NonNull String ceremonyId, byte @NonNull [] responseBody,
            @NonNull String browserBinding) {
        WebAuthnStoreKey.forAccountFence(this.credentialNamespace, this.relyingPartyId,
                requireNonNull(expectedUserHandle));
        validateActionPurpose(actionPurpose);
        requireNonNull(ceremonyId);
        requireNonNull(responseBody);
        byte[] binding = parseBinding(browserBinding);
        byte[] id = parseCeremonyId(ceremonyId);
        if (id == null) return WebAuthnReauthenticationResult.rejected(WebAuthnRejectionReason.CEREMONY_NOT_PENDING);
        if (responseBody.length == 0 || responseBody.length > this.settings.getMaximumResponseBodyBytes())
            return WebAuthnReauthenticationResult.rejected(WebAuthnRejectionReason.MALFORMED_RESPONSE);
        WebAuthnEngine.Finish finished = this.engine.completeReauthentication(
                expectedUserHandle.clone(), actionPurpose, id, binding, responseBody);
        return switch (finished.status()) {
            case SUCCEEDED -> {
                WebAuthnEngine.Verified verified = requireNonNull(finished.verified());
                yield WebAuthnReauthenticationResult.succeeded(new WebAuthnReauthentication(
                        this.credentialNamespace, this.relyingPartyId, verified.userHandle(),
                        verified.credentialId(), verified.backupEligible(), verified.backedUp(),
                        actionPurpose, ceremonyId));
            }
            case REJECTED -> WebAuthnReauthenticationResult.rejected(requireNonNull(finished.reason()));
            case UNAVAILABLE -> WebAuthnReauthenticationResult.unavailable();
            case INDETERMINATE -> WebAuthnReauthenticationResult.indeterminate();
            case RECONCILIATION_REQUIRED -> WebAuthnReauthenticationResult.reconciliationRequired();
            case PREPARED -> throw new IllegalStateException("Invalid completion outcome");
        };
    }

    /** Completes a second factor for the account whose first factor the application verified. It accepts only a
     * ceremony that {@link #beginSecondFactorResult(byte[], OperationBinding)} started for the same account. Any other
     * ceremony is rejected and stays pending.
     * @param verifiedUserHandle the handle that started this ceremony, from the application's own pending sign-in
     * @param ceremonyId opaque request handle
     * @param responseBody browser {@code PublicKeyCredential.toJSON()} bytes
     * @param browserBinding application-held browser-session binding
     * @return a verified second factor only after a confirmed admitted write
     * @since 1.2.0 */
    @CheckReturnValue public @NonNull WebAuthnSecondFactorResult completeSecondFactorResult(
            byte @NonNull [] verifiedUserHandle, @NonNull String ceremonyId, byte @NonNull [] responseBody,
            @NonNull OperationBinding browserBinding) {
        WebAuthnStoreKey.forAccountFence(this.credentialNamespace, this.relyingPartyId,
                requireNonNull(verifiedUserHandle));
        requireNonNull(ceremonyId);
        requireNonNull(responseBody);
        return completeSecondFactor(verifiedUserHandle.clone(), null, ceremonyId, responseBody,
                parseBinding(requireNonNull(browserBinding).toSecretString()));
    }

    /** Completes a second factor after a passkey sign-in. It accepts only a ceremony that
     * {@link #beginSecondFactorResult(String, OperationBinding)} started for the same account. The passkey of that
     * sign-in is rejected with {@link WebAuthnRejectionReason#CREDENTIAL_IS_FIRST_FACTOR}. Another passkey whose own
     * user verification is not established is rejected with
     * {@link WebAuthnRejectionReason#USER_VERIFICATION_NOT_ESTABLISHED}. If the passkey of the sign-in was removed,
     * the result is {@link WebAuthnRejectionReason#CREDENTIAL_REMOVED}. In each case the ceremony stays pending.
     * After a success call {@link #establishUserVerificationResult} with the same value.
     * @param sealedSignIn the value that started this ceremony
     * @param ceremonyId opaque request handle
     * @param responseBody browser {@code PublicKeyCredential.toJSON()} bytes
     * @param browserBinding the binding that sealed the sign-in
     * @return a verified second factor only after a confirmed admitted write
     * @since 1.2.0 */
    @CheckReturnValue public @NonNull WebAuthnSecondFactorResult completeSecondFactorResult(
            @NonNull String sealedSignIn, @NonNull String ceremonyId, byte @NonNull [] responseBody,
            @NonNull OperationBinding browserBinding) {
        requireNonNull(ceremonyId);
        requireNonNull(responseBody);
        byte[] binding = parseBinding(requireNonNull(browserBinding).toSecretString());
        WebAuthnSignInSealer.SignIn signIn = this.signInSealer.open(requireNonNull(sealedSignIn), binding);
        if (signIn == null)
            return WebAuthnSecondFactorResult.rejected(WebAuthnRejectionReason.SIGN_IN_NOT_PENDING);
        return completeSecondFactor(signIn.userHandle(), signIn.credentialId(), ceremonyId, responseBody, binding);
    }

    private @NonNull WebAuthnSecondFactorResult completeSecondFactor(byte @NonNull [] userHandle,
            byte @Nullable [] firstFactorId, @NonNull String ceremonyId, byte @NonNull [] responseBody,
            byte @NonNull [] binding) {
        byte[] id = parseCeremonyId(ceremonyId);
        if (id == null) return WebAuthnSecondFactorResult.rejected(WebAuthnRejectionReason.CEREMONY_NOT_PENDING);
        if (responseBody.length == 0 || responseBody.length > this.settings.getMaximumResponseBodyBytes())
            return WebAuthnSecondFactorResult.rejected(WebAuthnRejectionReason.MALFORMED_RESPONSE);
        WebAuthnEngine.Finish finished = this.engine.completeSecondFactor(
                userHandle, firstFactorId, id, binding, responseBody);
        return switch (finished.status()) {
            case SUCCEEDED -> {
                WebAuthnEngine.Verified verified = requireNonNull(finished.verified());
                yield WebAuthnSecondFactorResult.succeeded(new WebAuthnSecondFactor(
                        this.credentialNamespace, this.relyingPartyId, verified.userHandle(),
                        verified.credentialId(), ceremonyId, verified.userVerified(),
                        verified.backupEligible(), verified.backedUp()));
            }
            case REJECTED -> WebAuthnSecondFactorResult.rejected(requireNonNull(finished.reason()));
            case UNAVAILABLE -> WebAuthnSecondFactorResult.unavailable();
            case INDETERMINATE -> WebAuthnSecondFactorResult.indeterminate();
            case RECONCILIATION_REQUIRED -> WebAuthnSecondFactorResult.reconciliationRequired();
            case PREPARED -> throw new IllegalStateException("Invalid completion outcome");
        };
    }

    /** Finishes a passkey sign-in that waited for another factor, and records that user verification is established for
     * that passkey. Call it only after the application verified another factor of the account in the same sign-in, for
     * example its password or a TOTP code; Revetsec cannot check that. Sign the user in only if the result is
     * {@link WebAuthnUserVerificationResult.Established}, and then to the account of {@code verifiedUserHandle} and no
     * other. The result names no account, so it confirms nothing about one that the application remembered elsewhere.
     * <p>
     * A security key counts only through
     * {@link #completeSecondFactorResult(String, String, byte[], OperationBinding)}, which refuses this passkey
     * itself. The method that takes a user handle accepts every credential of the account, so never use its result
     * here.
     * <p>
     * Later sign-ins report {@link WebAuthnAuthentication#isUserVerificationEstablished()} as {@code true}, and the
     * passkey can complete a reauthentication. If that was so already, the call changes nothing and only confirms that
     * the passkey and its account are still active.
     * @param sealedSignIn the value of {@link #toSealedSignIn}
     * @param verifiedUserHandle handle of the account whose other factor was verified. The sign-in of another account
     * is rejected with {@link WebAuthnRejectionReason#ACCOUNT_MISMATCH}
     * @param browserBinding the binding that sealed the sign-in
     * @return confirmed state or fixed failure
     * @since 1.2.0 */
    @CheckReturnValue public @NonNull WebAuthnUserVerificationResult establishUserVerificationResult(
            @NonNull String sealedSignIn, byte @NonNull [] verifiedUserHandle,
            @NonNull OperationBinding browserBinding) {
        requireNonNull(verifiedUserHandle);
        WebAuthnSignInSealer.SignIn signIn = this.signInSealer.open(requireNonNull(sealedSignIn),
                parseBinding(requireNonNull(browserBinding).toSecretString()));
        if (signIn == null)
            return WebAuthnUserVerificationResult.rejected(WebAuthnRejectionReason.SIGN_IN_NOT_PENDING);
        if (!MessageDigest.isEqual(signIn.userHandle(), verifiedUserHandle))
            return WebAuthnUserVerificationResult.rejected(WebAuthnRejectionReason.ACCOUNT_MISMATCH);
        WebAuthnEngine.Management result = this.engine.establishUserVerification(
                signIn.userHandle(), signIn.credentialId());
        return switch (result.status()) {
            case ESTABLISHED -> WebAuthnUserVerificationResult.established();
            case REJECTED -> WebAuthnUserVerificationResult.rejected(requireNonNull(result.reason()));
            case UNAVAILABLE -> WebAuthnUserVerificationResult.unavailable();
            case INDETERMINATE -> WebAuthnUserVerificationResult.indeterminate();
            case RECONCILIATION_REQUIRED -> WebAuthnUserVerificationResult.reconciliationRequired();
            case LISTED, REMOVED, ABSENT, DISABLED, IMPORTED, ALREADY_PRESENT ->
                    throw new IllegalStateException("Invalid user-verification outcome");
        };
    }

    /** Registers one credential that another WebAuthn library created for this RP ID, so that its user keeps it. Call it
     * only from a job that an operator runs, with values from the application's own credential table, and never from a
     * request handler: the caller alone decides which account the key belongs to.
     * <p>
     * An import only adds. The same credential for the same account is
     * {@link WebAuthnCredentialImportResult.AlreadyPresent} and changes nothing, so the whole job can run again. These
     * are rejected:
     * <ul>
     *   <li>a credential ID of another account, or of this account with another key or use:
     *   {@link WebAuthnRejectionReason#CREDENTIAL_ALREADY_REGISTERED}</li>
     *   <li>a credential ID that was removed here: {@link WebAuthnRejectionReason#CREDENTIAL_REMOVED}</li>
     *   <li>a disabled account: {@link WebAuthnRejectionReason#ACCOUNT_DISABLED}</li>
     *   <li>an account that has as many credentials as the settings allow:
     *   {@link WebAuthnRejectionReason#CREDENTIAL_LIMIT_REACHED}</li>
     *   <li>a public key of another kind: {@link WebAuthnRejectionReason#PUBLIC_KEY_NOT_SUPPORTED}</li>
     * </ul>
     * A credential that was registered for another RP ID is stored, but its user can never sign in with it.
     * @param credential one row of the old credential table
     * @return whether the credential is registered, and never a proof that its user holds the key
     * @since 1.2.0 */
    @CheckReturnValue public @NonNull WebAuthnCredentialImportResult importCredentialResult(
            @NonNull WebAuthnCredentialImport credential) {
        WebAuthnEngine.Management result = this.engine.importCredential(requireNonNull(credential));
        return switch (result.status()) {
            case IMPORTED -> WebAuthnCredentialImportResult.imported();
            case ALREADY_PRESENT -> WebAuthnCredentialImportResult.alreadyPresent();
            case REJECTED -> WebAuthnCredentialImportResult.rejected(requireNonNull(result.reason()));
            case UNAVAILABLE -> WebAuthnCredentialImportResult.unavailable();
            case INDETERMINATE -> WebAuthnCredentialImportResult.indeterminate();
            case RECONCILIATION_REQUIRED -> WebAuthnCredentialImportResult.reconciliationRequired();
            case LISTED, REMOVED, ABSENT, DISABLED, ESTABLISHED ->
                    throw new IllegalStateException("Invalid import outcome");
        };
    }

    /** Lists active credential IDs for an app-approved account. The application must authorize
     * the current session and enforce CSRF and management policy before calling this method.
     * A listed ID is not an authentication proof.
     * @param approvedUserHandle app-approved account handle
     * @return authoritative listing or unavailable
     * @since 1.0.0 */
    @CheckReturnValue public @NonNull WebAuthnCredentialListResult listCredentialsResult(
            byte @NonNull [] approvedUserHandle) {
        WebAuthnEngine.Management result = this.engine.listCredentials(requireNonNull(approvedUserHandle).clone());
        return switch (result.status()) {
            case LISTED -> WebAuthnCredentialListResult.listed(result.credentialIds());
            case UNAVAILABLE -> WebAuthnCredentialListResult.unavailable();
            case REMOVED, ABSENT, DISABLED, ESTABLISHED, IMPORTED, ALREADY_PRESENT, REJECTED, INDETERMINATE,
                    RECONCILIATION_REQUIRED ->
                    throw new IllegalStateException("Invalid listing outcome");
        };
    }

    /** Permanently revokes a credential ID belonging to an app-approved account. The application
     * must authorize the current session and enforce CSRF and management policy. An uncertain
     * write requires authoritative reconciliation before another management action.
     * @param approvedUserHandle app-approved account handle
     * @param credentialId credential ID to revoke
     * @return confirmed removal, absence or fixed failure
     * @since 1.0.0 */
    @CheckReturnValue public @NonNull WebAuthnCredentialRemovalResult removeCredentialResult(
            byte @NonNull [] approvedUserHandle, byte @NonNull [] credentialId) {
        WebAuthnEngine.Management result = this.engine.removeCredential(
                requireNonNull(approvedUserHandle).clone(), requireNonNull(credentialId).clone());
        return switch (result.status()) {
            case REMOVED -> WebAuthnCredentialRemovalResult.removed();
            case ABSENT -> WebAuthnCredentialRemovalResult.absent();
            case UNAVAILABLE -> WebAuthnCredentialRemovalResult.unavailable();
            case INDETERMINATE -> WebAuthnCredentialRemovalResult.indeterminate();
            case RECONCILIATION_REQUIRED -> WebAuthnCredentialRemovalResult.reconciliationRequired();
            case LISTED, DISABLED, ESTABLISHED, IMPORTED, ALREADY_PRESENT, REJECTED ->
                    throw new IllegalStateException("Invalid removal outcome");
        };
    }

    /** Permanently disables the passkey fence for an app-approved namespace/RP/account handle,
     * including completions of pending ceremonies. There is no account-enable transition in
     * this API. Reopening {@link WebAuthnRecoveryGate} traffic admission, rebuilding the relying
     * party, repeating disable, or resealing records does not reenable the account.
     * The app must authorize this action, coordinate its own account state and existing sessions,
     * and reconcile uncertain effects. Disable retains credentials and ownership tombstones;
     * authorized listing, removal and permanent-record reseal remain available under admission.
     * A discoverable authentication begin has no account identity to reject; completion still
     * enforces the disabled fence. This operation does not terminate app sessions or revoke a
     * verification fact already returned to the application.
     * @param approvedUserHandle app-approved account handle
     * @return confirmed disabled state or fixed failure
     * @since 1.0.0 */
    @CheckReturnValue public @NonNull WebAuthnAccountDisableResult disableAccountResult(
            byte @NonNull [] approvedUserHandle) {
        WebAuthnEngine.Management result = this.engine.disableAccount(requireNonNull(approvedUserHandle).clone());
        return switch (result.status()) {
            case DISABLED -> WebAuthnAccountDisableResult.disabled();
            case UNAVAILABLE -> WebAuthnAccountDisableResult.unavailable();
            case INDETERMINATE -> WebAuthnAccountDisableResult.indeterminate();
            case RECONCILIATION_REQUIRED -> WebAuthnAccountDisableResult.reconciliationRequired();
            case LISTED, REMOVED, ABSENT, ESTABLISHED, IMPORTED, ALREADY_PRESENT, REJECTED ->
                    throw new IllegalStateException("Invalid disable outcome");
        };
    }

    /** Reseals one permanent, namespace-bound record with the current active sealing key.
     * Use {@link WebAuthnStoreKey#fromStoredForm(String)} with a trusted complete persistence
     * inventory to address revoked-credential tombstones as well as active records. The active
     * account credential list alone is not a complete key-rotation inventory.
     * The application must coordinate key rotation, retain the old key until every permanent
     * row has been resealed, and close admission during restore or uncertain outcomes. Ceremony
     * rows are short lived and are not eligible. Absence returns CONFLICT; an uncertain commit
     * returns UNKNOWN and requires authoritative reconciliation before proceeding. Healthy admitted
     * time is required before the timed attempt. This effect-only acknowledgement preserves a known
     * COMMITTED receipt after deadline, optional-completion or permit-close failure; it releases no
     * verification proof and performs no post-commit service-admission read.
     * @param key privileged credential, index, account-fence or namespace-clock address
     * @return the factual contextual compare-and-commit receipt
     * @since 1.0.0 */
    @CheckReturnValue public @NonNull WebAuthnStoreCommitReceipt resealStoreEntry(
            @NonNull WebAuthnStoreKey key) {
        return this.engine.resealStoreEntry(requireNonNull(key));
    }

    private @NonNull WebAuthnAuthenticationRequestResult authenticationRequestResult(
            WebAuthnEngine.@NonNull Start start, boolean secondFactor) {
        return switch (start.status()) {
            case PREPARED -> WebAuthnAuthenticationRequestResult.prepared(
                    authenticationRequest(requireNonNull(start.request()), secondFactor));
            case REJECTED -> WebAuthnAuthenticationRequestResult.rejected(requireNonNull(start.reason()));
            case UNAVAILABLE -> WebAuthnAuthenticationRequestResult.unavailable();
            case INDETERMINATE -> WebAuthnAuthenticationRequestResult.indeterminate();
            case RECONCILIATION_REQUIRED -> WebAuthnAuthenticationRequestResult.reconciliationRequired();
            case SUCCEEDED -> throw new IllegalStateException("Invalid begin outcome");
        };
    }

    private @NonNull WebAuthnBrowserRequest registrationRequest(WebAuthnEngine.@NonNull Request request,
            @NonNull WebAuthnRegistrationOptions options) {
        JsonObject rp = JsonObject.builder().put("id", this.relyingPartyId)
                .put("name", this.relyingPartyName).build();
        JsonObject user = JsonObject.builder().put("id", Base64Url.encode(options.getUserHandle()))
                .put("name", options.getUserName()).put("displayName", options.getUserDisplayName()).build();
        JsonArray parameters = JsonArray.fromElements(List.of(
                algorithm(-7), algorithm(-8), algorithm(-257)));
        List<JsonObject> exclusions = new ArrayList<>();
        for (WebAuthnEngine.Credential credential : request.credentials()) exclusions.add(JsonObject.builder()
                .put("type", "public-key").put("id", Base64Url.encode(credential.id())).build());
        WebAuthnRegistrationMode mode = options.getMode();
        JsonObject selection = switch (mode) {
            case PASSKEY -> JsonObject.builder().put("residentKey", "required")
                    .put("requireResidentKey", true).put("userVerification", "required").build();
            case PASSKEY_UPGRADE -> JsonObject.builder().put("residentKey", "required")
                    .put("requireResidentKey", true).put("userVerification", "preferred").build();
            case SECURITY_KEY -> JsonObject.builder().put("authenticatorAttachment", "cross-platform")
                    .put("residentKey", "discouraged")
                    .put("requireResidentKey", false).put("userVerification", "discouraged").build();
        };
        JsonObject.Builder publicKey = JsonObject.builder().put("rp", rp).put("user", user)
                .put("challenge", Base64Url.encode(request.challenge()))
                .put("pubKeyCredParams", parameters)
                .put("timeout", Long.valueOf(this.settings.getCeremonyLifetime().toMillis()))
                .put("excludeCredentials", JsonArray.fromElements(exclusions))
                .put("authenticatorSelection", selection)
                .put("attestation", "none")
                .put("extensions", JsonObject.builder().put("credProps", true).build());
        if (mode == WebAuthnRegistrationMode.SECURITY_KEY)
            publicKey.put("hints", JsonArray.fromElements(List.of(JsonString.fromValue("security-key"))));
        return new WebAuthnBrowserRequest(Base64Url.encode(request.ceremonyId()), publicKey.build(),
                mode == WebAuthnRegistrationMode.PASSKEY_UPGRADE);
    }

    /** Only a second factor names credentials: the other ceremonies work without revealing an account's credentials. */
    private @NonNull WebAuthnBrowserRequest authenticationRequest(WebAuthnEngine.@NonNull Request request,
            boolean secondFactor) {
        JsonObject.Builder publicKey = JsonObject.builder()
                .put("challenge", Base64Url.encode(request.challenge()))
                .put("rpId", this.relyingPartyId)
                .put("timeout", Long.valueOf(this.settings.getCeremonyLifetime().toMillis()))
                .put("userVerification", secondFactor ? "discouraged" : "required");
        if (secondFactor) publicKey.put("allowCredentials", JsonArray.fromElements(
                request.credentials().stream().map(WebAuthnRelyingParty::allowed).toList()));
        return new WebAuthnBrowserRequest(Base64Url.encode(request.ceremonyId()), publicKey.build(), false);
    }

    private static @NonNull JsonObject allowed(WebAuthnEngine.@NonNull Credential credential) {
        JsonObject.Builder descriptor = JsonObject.builder().put("type", "public-key")
                .put("id", Base64Url.encode(credential.id()));
        if (!credential.transports().isEmpty()) descriptor.put("transports", JsonArray.fromElements(
                credential.transports().stream().map(JsonString::fromValue).toList()));
        return descriptor.build();
    }

    private static @NonNull JsonObject algorithm(int identifier) {
        return JsonObject.builder().put("type", "public-key")
                .put("alg", JsonNumber.fromValue(Long.valueOf(identifier))).build();
    }

    private static byte @NonNull [] parseBinding(@NonNull String binding) {
        requireNonNull(binding);
        if (binding.length() != 43) throw new IllegalArgumentException("Invalid browser binding");
        try {
            byte[] decoded = Base64Url.decode(binding);
            if (decoded.length != 32) throw new IllegalArgumentException("Invalid browser binding");
            return decoded;
        } catch (EncodingException failure) {
            throw new IllegalArgumentException("Invalid browser binding");
        }
    }

    private static byte @Nullable [] parseCeremonyId(@NonNull String value) {
        if (value.length() != 43) return null;
        try {
            byte[] decoded = Base64Url.decode(value);
            return decoded.length == 32 ? decoded : null;
        } catch (EncodingException failure) {
            return null;
        }
    }

    private static void validateActionPurpose(@NonNull String actionPurpose) {
        requireNonNull(actionPurpose);
        if (actionPurpose.isEmpty() || actionPurpose.length() > 128)
            throw new IllegalArgumentException("Invalid WebAuthn action purpose");
        for (int i = 0; i < actionPurpose.length(); i++)
            if (actionPurpose.charAt(i) < 0x20 || actionPurpose.charAt(i) > 0x7e)
                throw new IllegalArgumentException("Invalid WebAuthn action purpose");
    }

    /** Redacts configuration and protocol state.
     * @return a fixed description
     * @since 1.0.0 */
    @Override public @NonNull String toString() { return "WebAuthnRelyingParty{<redacted>}"; }

    /** One caller-thread trusted configuration builder.
     * @since 1.0.0 */
    @NotThreadSafe @CheckReturnValue
    public static final class Builder {
        private final @NonNull String relyingPartyId;
        private @Nullable String relyingPartyName;
        private @Nullable Set<@NonNull String> allowedOrigins;
        private @Nullable String credentialNamespace;
        private @Nullable WebAuthnStore store;
        private @Nullable StateSealer stateSealer;
        private @Nullable WebAuthnRecoveryGate recoveryGate;
        private @Nullable WebAuthnSettings settings;
        private @NonNull Clock clock = Clock.systemUTC();
        private Builder(@NonNull String relyingPartyId) { this.relyingPartyId = relyingPartyId; }

        /** Sets a bounded RP display name.
         * @param name RP name, or null to clear the required name
         * @return this builder
         * @since 1.0.0 */
        public @NonNull Builder relyingPartyName(@Nullable String name) {
            this.relyingPartyName = name == null ? null : displayName(name); return this;
        }
        /** Sets exact trusted HTTPS origins on the configured RP ID or its dot-delimited
         * canonical subdomains. {@link WebAuthnRelyingParty#withLocalhostForDevelopment()} also allows
         * {@code http://localhost}, but no subdomain. Eligibility is not a wildcard allowlist: each origin and port
         * must be explicitly configured and is snapshotted into prepared ceremonies.
         * Use canonical lowercase DNS names; omit the default port of the scheme.
         * @param origins one to eight canonical origins, or null to clear the required set
         * @return this builder
         * @since 1.0.0 */
        public @NonNull Builder allowedOrigins(@Nullable Set<@NonNull String> origins) {
            if (origins == null) {
                this.allowedOrigins = null;
                return this;
            }
            if (origins.isEmpty() || origins.size() > 8)
                throw new IllegalArgumentException("Invalid WebAuthn origin count");
            Set<String> copy = Set.copyOf(origins);
            for (String origin : copy)
                if (!WebAuthnOrigins.isAllowed(origin, this.relyingPartyId))
                    throw new IllegalArgumentException("Invalid WebAuthn origin");
            this.allowedOrigins = copy; return this;
        }
        /** Sets the app-controlled credential namespace.
         * @param namespace namespace, or null to clear the required namespace
         * @return this builder
         * @since 1.0.0 */
        public @NonNull Builder credentialNamespace(@Nullable String namespace) {
            if (namespace != null)
                WebAuthnStoreKey.forNamespaceClock(namespace, this.relyingPartyId);
            this.credentialNamespace = namespace; return this;
        }
        /** Selects the app-owned authoritative store.
         * @param store store, or null to clear the required store
         * @return this builder
         * @since 1.0.0 */
        public @NonNull Builder store(@Nullable WebAuthnStore store) {
            this.store = store; return this;
        }
        /** Selects the app-provisioned record sealer.
         * @param sealer sealer, or null to clear the required sealer
         * @return this builder
         * @since 1.0.0 */
        public @NonNull Builder stateSealer(@Nullable StateSealer sealer) {
            this.stateSealer = sealer; return this;
        }
        /** Selects the app-owned durable restore admission barrier.
         * @param gate gate, or null to clear the required gate
         * @return this builder
         * @since 1.0.0 */
        public @NonNull Builder recoveryGate(@Nullable WebAuthnRecoveryGate gate) {
            this.recoveryGate = gate; return this;
        }
        /** Selects bounded WebAuthn settings. Null restores the selected defaults.
         * @param settings settings or null for defaults
         * @return this builder
         * @since 1.0.0 */
        public @NonNull Builder settings(@Nullable WebAuthnSettings settings) {
            this.settings = settings; return this;
        }
        @NonNull Builder clockForTesting(@NonNull Clock clock) {
            this.clock = requireNonNull(clock); return this;
        }
        /** Inspects only the current configuration shape. The immutable, ordered result contains
         * fixed codes and no supplied values; it does not call application dependencies.
         * @return every missing required setting, or an empty list
         * @since 1.0.0 */
        @CheckReturnValue public @NonNull List<@NonNull ConfigurationDiagnostic> configurationDiagnostics() {
            List<ConfigurationDiagnostic> issues = new ArrayList<>(6);
            if (this.relyingPartyName == null) issues.add(ConfigurationDiagnostic.WEBAUTHN_RELYING_PARTY_NAME_REQUIRED);
            if (this.credentialNamespace == null) issues.add(ConfigurationDiagnostic.WEBAUTHN_CREDENTIAL_NAMESPACE_REQUIRED);
            if (this.allowedOrigins == null) issues.add(ConfigurationDiagnostic.WEBAUTHN_ALLOWED_ORIGINS_REQUIRED);
            if (this.store == null) issues.add(ConfigurationDiagnostic.WEBAUTHN_STORE_REQUIRED);
            if (this.stateSealer == null) issues.add(ConfigurationDiagnostic.WEBAUTHN_STATE_SEALER_REQUIRED);
            if (this.recoveryGate == null) issues.add(ConfigurationDiagnostic.WEBAUTHN_RECOVERY_GATE_REQUIRED);
            return List.copyOf(issues);
        }
        /** Builds the immutable RP without performing a store or gate callback.
         * @return configured relying party
         * @since 1.0.0 */
        @CheckReturnValue public @NonNull WebAuthnRelyingParty build() {
            List<ConfigurationDiagnostic> issues = configurationDiagnostics();
            if (!issues.isEmpty()) throw new NullPointerException(issues.get(0).getFieldCode());
            return new WebAuthnRelyingParty(this);
        }
        /** Redacts configuration.
         * @return a fixed description
         * @since 1.0.0 */
        @Override public @NonNull String toString() { return "WebAuthnRelyingParty.Builder{<redacted>}"; }
    }

    private static @NonNull String displayName(@NonNull String name) {
        requireNonNull(name);
        com.revetsec.json.JsonString.fromValue(name);
        if (name.isEmpty() || name.codePointCount(0, name.length()) > 64)
            throw new IllegalArgumentException("Invalid WebAuthn RP name");
        for (int offset = 0; offset < name.length();) {
            int point = name.codePointAt(offset);
            if (Character.isISOControl(point)) throw new IllegalArgumentException("Invalid WebAuthn RP name");
            offset += Character.charCount(point);
        }
        return name;
    }
}
