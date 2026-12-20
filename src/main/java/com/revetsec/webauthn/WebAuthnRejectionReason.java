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

import javax.annotation.concurrent.Immutable;

/** Fixed reasons for a refused passkey operation, for server logs and metrics. A reason names the first check that
 * failed and carries no account, credential, challenge, origin or other request value.
 * <p>
 * Do not send the reason to the browser: {@link #CREDENTIAL_UNKNOWN}, {@link #CREDENTIAL_REMOVED},
 * {@link #CREDENTIAL_ALREADY_REGISTERED} and {@link #ACCOUNT_DISABLED}, for example, reveal whether a credential or an
 * account exists. Answer every rejection the same way. The browser response is untrusted, so a reason describes that
 * response; it does not prove what the user or the browser did.
 * @since 1.0.0 */
@Immutable
public enum WebAuthnRejectionReason {
    /** The response is empty, exceeds a configured size limit, is not valid JSON, or has a missing, mistyped or
     * inconsistent field. Submit the browser's unmodified {@code PublicKeyCredential.toJSON()} output.
     * @since 1.2.0 */
    MALFORMED_RESPONSE,
    /** The response uses an attestation format, a key algorithm or an extension result that Revetsec does not accept.
     * Pass the prepared options to the browser unmodified.
     * @since 1.2.0 */
    UNSUPPORTED_RESPONSE,
    /** No pending ceremony matches the ceremony ID: the ID is malformed or unknown, or the ceremony expired or was
     * already completed.
     * @since 1.2.0 */
    CEREMONY_NOT_PENDING,
    /** The ceremony or the response belongs to another operation: registration instead of sign-in or the reverse, a
     * sign-in instead of a reauthentication or a second factor, another action purpose, or another challenge.
     * @since 1.2.0 */
    CEREMONY_MISMATCH,
    /** The ceremony was started with another browser binding, for example because the application session changed
     * between start and finish.
     * @since 1.2.0 */
    BROWSER_BINDING_MISMATCH,
    /** The sealed passkey sign-in does not open: it is older than ten minutes or was changed, or the browser binding,
     * the namespace, the RP ID or the sealing key is another one. The user must sign in with the passkey again.
     * @since 1.2.0 */
    SIGN_IN_NOT_PENDING,
    /** The browser reported an origin that was not in {@code allowedOrigins} when the ceremony started.
     * @since 1.2.0 */
    ORIGIN_NOT_ALLOWED,
    /** The browser reported that the page was embedded in a page from another origin.
     * @since 1.2.0 */
    CROSS_ORIGIN,
    /** The authenticator used another RP ID than the configured one.
     * @since 1.2.0 */
    RELYING_PARTY_ID_MISMATCH,
    /** The authenticator did not report that a user was present.
     * @since 1.2.0 */
    USER_NOT_PRESENT,
    /** The authenticator did not report that it verified the user, for example by PIN or biometric.
     * @since 1.2.0 */
    USER_NOT_VERIFIED,
    /** The browser reported that the new passkey is not discoverable, so sign-in could never use it. A registration
     * with {@link WebAuthnRegistrationMode#SECURITY_KEY} accepts such a credential.
     * @since 1.2.0 */
    CREDENTIAL_NOT_DISCOVERABLE,
    /** The new credential ID is already registered to this or another account, or was removed earlier. Removed
     * credential IDs stay reserved. An import reports a removed credential as {@link #CREDENTIAL_REMOVED}.
     * @since 1.2.0 */
    CREDENTIAL_ALREADY_REGISTERED,
    /** The account already has as many credentials as {@link WebAuthnSettings#getMaximumExcludedCredentials()} allows.
     * The user must remove one first.
     * @since 1.2.0 */
    CREDENTIAL_LIMIT_REACHED,
    /** The presented credential is not registered, or the account has no credential for this operation: it never
     * registered one, or it has only the passkey that was the first factor.
     * @since 1.2.0 */
    CREDENTIAL_UNKNOWN,
    /** The presented or imported credential was removed, or the passkey of a sign-in that still waits for another
     * factor. The user's device can still offer it.
     * @since 1.2.0 */
    CREDENTIAL_REMOVED,
    /** The presented credential was registered or imported with {@link WebAuthnRegistrationMode#SECURITY_KEY}, so it is only
     * accepted as a second factor.
     * @since 1.2.0 */
    CREDENTIAL_SECOND_FACTOR_ONLY,
    /** The credential presented as the second factor is the passkey that started this sign-in. Another credential or
     * another kind of factor is needed.
     * @since 1.2.0 */
    CREDENTIAL_IS_FIRST_FACTOR,
    /** The presented passkey was created without user verification, or imported without a record of it, and the
     * application has not recorded another factor since. It cannot confirm a sensitive action yet, and it is no second
     * factor after a sign-in with another passkey; see {@link WebAuthnAuthentication#isUserVerificationEstablished()}.
     * @since 1.2.0 */
    USER_VERIFICATION_NOT_ESTABLISHED,
    /** The response or the ceremony names another account than the expected one or the credential's owner. Or the
     * other factor after a passkey sign-in was verified for another account.
     * @since 1.2.0 */
    ACCOUNT_MISMATCH,
    /** Passkeys are permanently disabled for the account.
     * @since 1.2.0 */
    ACCOUNT_DISABLED,
    /** The signature does not verify with the registered public key.
     * @since 1.2.0 */
    SIGNATURE_INVALID,
    /** The authenticator reported a different backup eligibility than the registration or the import recorded. It is
     * fixed for the credential's lifetime.
     * @since 1.2.0 */
    BACKUP_ELIGIBILITY_CHANGED,
    /** The public key of an imported credential is not a well-formed ES256, EdDSA (Ed25519) or RS256 key that Revetsec
     * accepts. A registration never reports it.
     * @since 1.2.0 */
    PUBLIC_KEY_NOT_SUPPORTED,
    /** A non-increasing nonzero signature counter requires account review. */
    COUNTER_RISK
}
