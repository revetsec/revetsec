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

package com.revetsec.saml;

import com.revetsec.internal.xml.EnvelopedSignatureVerifier;
import com.revetsec.internal.xml.SamlResponseStructure;
import com.revetsec.internal.xml.SecureXmlParser;
import com.revetsec.internal.xml.XmlNcName;
import com.revetsec.internal.ObserverDispatch;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import com.google.errorprone.annotations.CheckReturnValue;

import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.List;
import java.util.Base64;
import java.nio.ByteBuffer;
import java.security.NoSuchAlgorithmException;
import java.util.function.Function;
import java.util.function.Supplier;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * An immutable SAML 2.0 service provider for Redirect or POST login requests, POST assertion
 * response completion and signed Redirect or POST logout. The application owns browser cookies or pending storage,
 * account linking and application sessions. The replay cache is supplied explicitly and must
 * be shared across nodes for a distributed deployment.
 *
 * @since 1.0.0
 */
@ThreadSafe
public final class SamlServiceProvider {
    private static final @NonNull String XML_DSIG_SECURE_VALIDATION =
            "org.jcp.xml.dsig.secureValidation";
    private static final @NonNull String XML_ENCRYPTION = "http://www.w3.org/2001/04/xmlenc#";
    private final @NonNull String entityId;
    private final @NonNull URI assertionConsumerServiceUrl;
    private final @Nullable URI singleLogoutServiceUrl;
    private final @Nullable URI postSingleLogoutServiceUrl;
    private final @NonNull SamlReplayCache replayCache;
    private final @Nullable PrivateKey signingKey;
    private final @Nullable SamlCredential signingCredential;
    private final @NonNull List<@NonNull SamlCredential> decryptionCredentials;
    private final @NonNull Clock clock;
    private final @NonNull SecureRandom random;
    private final @NonNull Duration clockSkew;
    private final @NonNull Duration maximumResponseAge;
    private final @NonNull Duration pendingLifetime;
    private final @NonNull Duration replayBudget;
    private final @NonNull SamlObserver observer;

    private SamlServiceProvider(@NonNull Builder builder) {
        this.entityId = builder.entityId;
        this.assertionConsumerServiceUrl = Objects.requireNonNull(builder.assertionConsumerServiceUrl);
        this.singleLogoutServiceUrl = builder.singleLogoutServiceUrl;
        this.postSingleLogoutServiceUrl = builder.postSingleLogoutServiceUrl;
        this.replayCache = Objects.requireNonNull(builder.replayCache);
        this.signingKey = builder.signingKey;
        this.signingCredential = builder.signingCredential;
        this.decryptionCredentials = List.copyOf(builder.decryptionCredentials);
        this.clock = builder.clock;
        this.random = builder.random;
        this.clockSkew = builder.clockSkew;
        this.maximumResponseAge = builder.maximumResponseAge;
        this.pendingLifetime = builder.pendingLifetime;
        this.replayBudget = builder.replayBudget;
        this.observer = builder.observer;
    }

    /**
     * Begins SP configuration with its exact entity ID.
     *
     * @param entityId nonempty SP entity ID, well-formed text of at most 2048 UTF-16 code units
     * @return a builder
     * @since 1.0.0
     */
    public static @NonNull Builder withEntityId(@NonNull String entityId) {
        if (!PendingSamlAuthenticationCodec.fitsText(Objects.requireNonNull(entityId), 2048))
            throw new IllegalArgumentException("Invalid SP entity ID");
        return new Builder(entityId);
    }

    /**
     * Creates one outbound Redirect AuthnRequest with a fresh request ID and RelayState handle.
     * Persist its pending state in the initiating browser before sending the redirect.
     *
     * @param identityProvider approved IdP connection
     * @return a prepared redirect and pending state, rejection, or unavailability
     * @since 1.0.0
     */
    public @NonNull SamlAuthenticationRequestResult beginAuthenticationResult(
            @NonNull SamlIdentityProvider identityProvider) {
        return beginAuthenticationResult(identityProvider, SamlAuthenticationRequestOptions.builder().build());
    }

    /**
     * Begins a Redirect AuthnRequest with per-login authentication and NameID policy and application state.
     * @param identityProvider approved IdP connection
     * @param options request policy sealed into pending state
     * @return prepared request and pending state, rejection or unavailability
     * @since 1.0.0
     */
    public @NonNull SamlAuthenticationRequestResult beginAuthenticationResult(
            @NonNull SamlIdentityProvider identityProvider,
            @NonNull SamlAuthenticationRequestOptions options) {
        return observed(SamlObserver.Operation.BEGIN_AUTHENTICATION, identityProvider, SamlAuthenticationRequestResult.Unavailable.INSTANCE,
                () -> beginAuthenticationInternal(identityProvider, options), SamlServiceProvider::outcome);
    }

    private @NonNull SamlAuthenticationRequestResult beginAuthenticationInternal(
            @NonNull SamlIdentityProvider identityProvider,
            @NonNull SamlAuthenticationRequestOptions options) {
        Objects.requireNonNull(identityProvider);
        Objects.requireNonNull(options);
        URI endpoint = identityProvider.redirectSingleSignOnService();
        if (endpoint == null) return SamlAuthenticationRequestResult.Rejected.CONFIGURATION;
        SamlRedirectAuthnRequest.Result prepared = SamlRedirectAuthnRequest.prepare(entityId,
                assertionConsumerServiceUrl, endpoint, signingKey,
                identityProvider.wantAuthnRequestsSigned(), random, clock, pendingLifetime, options);
        if (prepared instanceof SamlRedirectAuthnRequest.Rejected)
            return SamlAuthenticationRequestResult.Rejected.CONFIGURATION;
        if (prepared instanceof SamlRedirectAuthnRequest.Unavailable)
            return SamlAuthenticationRequestResult.Unavailable.INSTANCE;
        SamlRedirectAuthnRequest.Prepared request = (SamlRedirectAuthnRequest.Prepared) prepared;
        PendingSamlAuthentication pending = new PendingSamlAuthentication(entityId, request.requestId(),
                request.relayState(), identityProvider.getConnectionId(), identityProvider.getEntityId(),
                assertionConsumerServiceUrl.toASCIIString(), request.issuedAt(), request.expiresAt(), options);
        return new SamlAuthenticationRequestResult.Prepared(request.redirect(), pending);
    }

    /**
     * Begins a POST-binding AuthnRequest. The returned form contains a signed XML request when
     * this SP has a signing key. Persist pending state before delivering the form page.
     *
     * @param identityProvider approved IdP connection with a POST endpoint
     * @return prepared form and pending state, rejection or unavailability
     * @since 1.0.0
     */
    public @NonNull SamlAuthenticationRequestResult beginPostAuthenticationResult(
            @NonNull SamlIdentityProvider identityProvider) {
        return beginPostAuthenticationResult(identityProvider, SamlAuthenticationRequestOptions.builder().build());
    }

    /**
     * Begins a POST AuthnRequest with per-login authentication and NameID policy and application state.
     * @param identityProvider approved IdP connection with a POST endpoint
     * @param options request policy sealed into pending state
     * @return prepared form and pending state, rejection or unavailability
     * @since 1.0.0
     */
    public @NonNull SamlAuthenticationRequestResult beginPostAuthenticationResult(
            @NonNull SamlIdentityProvider identityProvider,
            @NonNull SamlAuthenticationRequestOptions options) {
        return observed(SamlObserver.Operation.BEGIN_POST_AUTHENTICATION, identityProvider, SamlAuthenticationRequestResult.Unavailable.INSTANCE,
                () -> beginPostAuthenticationInternal(identityProvider, options), SamlServiceProvider::outcome);
    }

    private @NonNull SamlAuthenticationRequestResult beginPostAuthenticationInternal(
            @NonNull SamlIdentityProvider identityProvider,
            @NonNull SamlAuthenticationRequestOptions options) {
        Objects.requireNonNull(identityProvider);
        Objects.requireNonNull(options);
        URI endpoint = identityProvider.postSingleSignOnService();
        if (endpoint == null) return SamlAuthenticationRequestResult.Rejected.CONFIGURATION;
        SamlRedirectAuthnRequest.Result prepared = SamlRedirectAuthnRequest.preparePost(entityId,
                assertionConsumerServiceUrl, endpoint, signingKey,
                identityProvider.wantAuthnRequestsSigned(), random, clock, pendingLifetime, options);
        if (prepared instanceof SamlRedirectAuthnRequest.Rejected)
            return SamlAuthenticationRequestResult.Rejected.CONFIGURATION;
        if (prepared instanceof SamlRedirectAuthnRequest.Unavailable)
            return SamlAuthenticationRequestResult.Unavailable.INSTANCE;
        SamlRedirectAuthnRequest.PostPrepared request = (SamlRedirectAuthnRequest.PostPrepared) prepared;
        PendingSamlAuthentication pending = new PendingSamlAuthentication(entityId, request.requestId(),
                request.relayState(), identityProvider.getConnectionId(), identityProvider.getEntityId(),
                assertionConsumerServiceUrl.toASCIIString(), request.issuedAt(), request.expiresAt(), options);
        return new SamlAuthenticationRequestResult.PostPrepared(request.form(), pending);
    }

    /**
     * Completes an SP-initiated login. It authenticates the browser's pending record and RelayState
     * before parsing XML. Identity is returned only after a successful atomic replay insertion.
     * The application clears the pending cookie on every terminal outcome.
     * The fixed assertion attribute profile is described by {@link SamlAttribute}. An exceeded
     * attribute limit rejects the entire login before replay insertion; store-backed pending
     * state has already been consumed before XML parsing. Start a new login after rejection.
     *
     * @param message opaque POST-binding message
     * @param pendingSource pending state received from the initiating browser
     * @param identityProvider approved IdP connection
     * @return a result with identity only on success
     * @since 1.0.0
     */
    public @NonNull SamlAuthenticationResult completeAuthenticationResult(@NonNull SamlPostBindingMessage message,
            @NonNull PendingSamlAuthenticationSource pendingSource,
            @NonNull SamlIdentityProvider identityProvider) {
        return observed(SamlObserver.Operation.COMPLETE_AUTHENTICATION, identityProvider, SamlAuthenticationResult.Unavailable.INSTANCE,
                result -> result instanceof SamlAuthenticationResult.StatusReceived && !pendingSource.consumesStoredRecord()
                        ? SamlAuthenticationResult.Unavailable.INSTANCE : SamlAuthenticationResult.Indeterminate.INSTANCE,
                () -> completeAuthenticationInternal(message, pendingSource, identityProvider),
                SamlServiceProvider::outcome);
    }

    private @NonNull SamlAuthenticationResult completeAuthenticationInternal(@NonNull SamlPostBindingMessage message,
            @NonNull PendingSamlAuthenticationSource pendingSource,
            @NonNull SamlIdentityProvider identityProvider) {
        Objects.requireNonNull(message);
        Objects.requireNonNull(pendingSource);
        Objects.requireNonNull(identityProvider);
        if (message.getKind() != SamlPostBindingMessage.Kind.RESPONSE)
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.MESSAGE);
        PendingSamlAuthenticationSource.Resolution resolution = pendingSource.resolve(clock,
                message.relayState(), replayBudget);
        if (resolution instanceof PendingSamlAuthenticationSource.Rejected)
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.PENDING);
        if (resolution instanceof PendingSamlAuthenticationSource.Unavailable)
            return SamlAuthenticationResult.Unavailable.INSTANCE;
        if (resolution instanceof PendingSamlAuthenticationSource.Indeterminate)
            return SamlAuthenticationResult.Indeterminate.INSTANCE;
        PendingSamlAuthentication pending = ((PendingSamlAuthenticationSource.Resolved) resolution).pending();
        Instant now;
        try { now = clock.instant(); }
        catch (RuntimeException exception) { return SamlAuthenticationResult.Unavailable.INSTANCE; }
        if (!entityId.equals(pending.spEntityId()) || !identityProvider.getConnectionId().equals(pending.connectionId())
                || !identityProvider.getEntityId().equals(pending.idpEntityId())
                || !assertionConsumerServiceUrl.toASCIIString().equals(pending.acs())
                || !pending.issuedAt().isBefore(pending.expiresAt()) || !now.isBefore(pending.expiresAt())
                || !sameHandle(pending.relayState(), message.relayState()))
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.PENDING);
        SamlInboundResponse.Result inbound = SamlInboundResponse.parse(message);
        if (inbound instanceof SamlInboundResponse.Rejected)
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.MESSAGE);
        if (inbound instanceof SamlInboundResponse.Unavailable)
            return SamlAuthenticationResult.Unavailable.INSTANCE;
        SamlInboundResponse.Accepted parsed = (SamlInboundResponse.Accepted) inbound;
        if (parsed.shape().getAssertion() == null && parsed.shape().getEncryptedAssertion() == null)
            return statusResult(parsed, pending, identityProvider, now);
        SamlInboundResponse.SignatureResult signatures = SamlInboundResponse.verifySuccessSignatures(
                parsed, identityProvider.signingKeys(), decryptionKeys(),
                identityProvider.allowAesCbcEncryption(), identityProvider.allowSha1Signatures(), random);
        if (signatures instanceof SamlInboundResponse.SignatureRejected rejected)
            return new SamlAuthenticationResult.Rejected("DECRYPTION".equals(rejected.reason())
                    ? SamlAuthenticationResult.Reason.DECRYPTION : SamlAuthenticationResult.Reason.SIGNATURE);
        if (signatures instanceof SamlInboundResponse.SignatureUnavailable)
            return SamlAuthenticationResult.Unavailable.INSTANCE;
        SamlResponseSemantics.Expectation expected = new SamlResponseSemantics.Expectation(entityId,
                identityProvider.getConnectionId(), identityProvider.getEntityId(),
                assertionConsumerServiceUrl.toASCIIString(), pending.requestId(), pending.relayState(),
                pending.expiresAt(), clock, clockSkew, maximumResponseAge,
                identityProvider.requireSignedAssertions(), identityProvider.authorizedIdentifierScopes(),
                replayCache, replayBudget);
        SamlResponseSemantics.Result checked = SamlResponseSemantics.validate(
                (SamlInboundResponse.SignaturesVerified) signatures, expected,
                pending.issuedAt(), pending.options());
        if (checked instanceof SamlResponseSemantics.Rejected rejected)
            return new SamlAuthenticationResult.Rejected(map(rejected.reason()));
        if (checked instanceof SamlResponseSemantics.Unavailable)
            return SamlAuthenticationResult.Unavailable.INSTANCE;
        if (checked instanceof SamlResponseSemantics.Indeterminate)
            return SamlAuthenticationResult.Indeterminate.INSTANCE;
        return new SamlAuthenticationResult.Succeeded(new SamlAuthentication(identityProvider.getConnectionId(),
                identityProvider.getEntityId(), (SamlResponseSemantics.Accepted) checked, false),
                pending.getApplicationData().orElse(null));
    }

    /**
     * Completes an IdP-initiated login only for a connection that explicitly enables it.
     * A non-empty RelayState is rejected and never treated as an application return destination.
     * Some IdPs post an empty RelayState form field; this method treats that field as absent. The
     * assertion age is limited to two minutes before skew.
     * The same fixed {@link SamlAttribute} limits apply as for an SP-initiated login.
     *
     * @param message POST-binding message
     * @param identityProvider approved IdP connection
     * @return validated identity or a fixed non-success outcome
     * @since 1.0.0
     */
    public @NonNull SamlAuthenticationResult completeUnsolicitedAuthenticationResult(
            @NonNull SamlPostBindingMessage message, @NonNull SamlIdentityProvider identityProvider) {
        return observed(SamlObserver.Operation.COMPLETE_UNSOLICITED_AUTHENTICATION, identityProvider, SamlAuthenticationResult.Unavailable.INSTANCE,
                result -> SamlAuthenticationResult.Indeterminate.INSTANCE,
                () -> completeUnsolicitedAuthenticationInternal(message, identityProvider),
                SamlServiceProvider::outcome);
    }

    private @NonNull SamlAuthenticationResult completeUnsolicitedAuthenticationInternal(
            @NonNull SamlPostBindingMessage message, @NonNull SamlIdentityProvider identityProvider) {
        Objects.requireNonNull(message);
        Objects.requireNonNull(identityProvider);
        if (message.getKind() != SamlPostBindingMessage.Kind.RESPONSE)
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.MESSAGE);
        // Some IdPs post an empty RelayState field when no value is configured. It carries nothing, so this
        // path alone reads it as absent. Any other value is refused: no login here could have issued it.
        String relayState = message.relayState();
        if (!identityProvider.allowUnsolicitedResponses() || (relayState != null && !relayState.isEmpty()))
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.REQUEST_BINDING);
        SamlInboundResponse.Result inbound = SamlInboundResponse.parse(message);
        if (inbound instanceof SamlInboundResponse.Rejected)
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.MESSAGE);
        if (inbound instanceof SamlInboundResponse.Unavailable)
            return SamlAuthenticationResult.Unavailable.INSTANCE;
        SamlInboundResponse.Accepted parsed = (SamlInboundResponse.Accepted) inbound;
        if (parsed.shape().getAssertion() == null && parsed.shape().getEncryptedAssertion() == null)
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.STATUS);
        SamlInboundResponse.SignatureResult signatures = SamlInboundResponse.verifySuccessSignatures(parsed,
                identityProvider.signingKeys(), decryptionKeys(), identityProvider.allowAesCbcEncryption(),
                identityProvider.allowSha1Signatures(), random);
        if (signatures instanceof SamlInboundResponse.SignatureRejected rejected)
            return new SamlAuthenticationResult.Rejected("DECRYPTION".equals(rejected.reason())
                    ? SamlAuthenticationResult.Reason.DECRYPTION : SamlAuthenticationResult.Reason.SIGNATURE);
        if (signatures instanceof SamlInboundResponse.SignatureUnavailable)
            return SamlAuthenticationResult.Unavailable.INSTANCE;
        Duration age = maximumResponseAge.compareTo(Duration.ofMinutes(2)) < 0
                ? maximumResponseAge : Duration.ofMinutes(2);
        SamlResponseSemantics.Expectation expected = new SamlResponseSemantics.Expectation(entityId,
                identityProvider.getConnectionId(), identityProvider.getEntityId(),
                assertionConsumerServiceUrl.toASCIIString(), null, null, null, clock, clockSkew, age,
                identityProvider.requireSignedAssertions(), identityProvider.authorizedIdentifierScopes(),
                replayCache, replayBudget);
        SamlResponseSemantics.Result checked = SamlResponseSemantics.validate(
                (SamlInboundResponse.SignaturesVerified) signatures, expected);
        if (checked instanceof SamlResponseSemantics.Rejected rejected)
            return new SamlAuthenticationResult.Rejected(map(rejected.reason()));
        if (checked instanceof SamlResponseSemantics.Unavailable)
            return SamlAuthenticationResult.Unavailable.INSTANCE;
        if (checked instanceof SamlResponseSemantics.Indeterminate)
            return SamlAuthenticationResult.Indeterminate.INSTANCE;
        return new SamlAuthenticationResult.Succeeded(new SamlAuthentication(identityProvider.getConnectionId(),
                identityProvider.getEntityId(), (SamlResponseSemantics.Accepted) checked, true));
    }

    /**
     * Validates a signed IdP-initiated HTTP-Redirect LogoutRequest. A successful result only
     * identifies sessions; the application remains responsible for ending them.
     * <p>
     * An encrypted NameID ({@code EncryptedID}) is decrypted with the SP's decryption credentials,
     * under the same algorithm rules as an encrypted assertion, and the result has the same form as
     * for a plain NameID. Decryption runs only after the signature and every other message check have
     * passed and the replay cache has recorded the request ID. A request that fails to decrypt is
     * rejected and stays recorded, so the IdP must send a new request. An SP without a decryption
     * credential rejects every request with an encrypted NameID.
     *
     * @param message parsed raw-query Redirect message
     * @param identityProvider approved IdP connection
     * @return checked logout request or a fixed failure
     * @since 1.0.0
     */
    public @NonNull SamlLogoutRequestResult acceptLogoutRequestResult(
            @NonNull SamlRedirectBindingMessage message,
            @NonNull SamlIdentityProvider identityProvider) {
        return observed(SamlObserver.Operation.ACCEPT_LOGOUT_REQUEST, identityProvider, SamlLogoutRequestResult.Unavailable.INSTANCE,
                result -> SamlLogoutRequestResult.Indeterminate.INSTANCE, () -> acceptLogoutRequestInternal(message, identityProvider), SamlServiceProvider::outcome);
    }

    private @NonNull SamlLogoutRequestResult acceptLogoutRequestInternal(
            @NonNull SamlRedirectBindingMessage message,
            @NonNull SamlIdentityProvider identityProvider) {
        Objects.requireNonNull(message);
        Objects.requireNonNull(identityProvider);
        URI logoutEndpoint = singleLogoutServiceUrl;
        if (logoutEndpoint == null || message.getKind() != SamlRedirectBindingMessage.Kind.REQUEST
                || !message.verify(identityProvider.signingKeys(), identityProvider.allowSha1Signatures()))
            return SamlLogoutRequestResult.Rejected.INSTANCE;
        SecureXmlParser.Result parsed = SecureXmlParser.parseResponse(message.xml());
        if (parsed instanceof SecureXmlParser.Result.Unavailable)
            return SamlLogoutRequestResult.Unavailable.INSTANCE;
        if (!(parsed instanceof SecureXmlParser.Result.Accepted accepted))
            return SamlLogoutRequestResult.Rejected.INSTANCE;
        return acceptLogoutRequestDocument(accepted.getDocument().getDocumentElement(), message.relayState(),
                identityProvider, logoutEndpoint, false);
    }

    /**
     * Validates an IdP-initiated POST LogoutRequest whose XML signature covers its exact root.
     * The application matches the checked session fields and ends only matching local sessions.
     * An encrypted NameID is handled as for
     * {@link #acceptLogoutRequestResult(SamlRedirectBindingMessage, SamlIdentityProvider)}.
     *
     * @param message parsed logout form message
     * @param identityProvider approved IdP connection
     * @return checked logout request or a fixed failure
     * @since 1.0.0
     */
    public @NonNull SamlLogoutRequestResult acceptLogoutRequestResult(@NonNull SamlPostBindingMessage message,
            @NonNull SamlIdentityProvider identityProvider) {
        return observed(SamlObserver.Operation.ACCEPT_LOGOUT_REQUEST, identityProvider, SamlLogoutRequestResult.Unavailable.INSTANCE,
                result -> SamlLogoutRequestResult.Indeterminate.INSTANCE, () -> {
            Objects.requireNonNull(message);
            Objects.requireNonNull(identityProvider);
            URI endpoint = postSingleLogoutServiceUrl;
            if (endpoint == null || message.getKind() != SamlPostBindingMessage.Kind.REQUEST)
                return SamlLogoutRequestResult.Rejected.INSTANCE;
            SecureXmlParser.Result parsed = SecureXmlParser.parseResponse(message.xml());
            if (parsed instanceof SecureXmlParser.Result.Unavailable)
                return SamlLogoutRequestResult.Unavailable.INSTANCE;
            if (!(parsed instanceof SecureXmlParser.Result.Accepted accepted))
                return SamlLogoutRequestResult.Rejected.INSTANCE;
            EnvelopedSignatureVerifier.Result proof = EnvelopedSignatureVerifier.verifyLogout(accepted,
                    identityProvider.signingKeys(), identityProvider.allowSha1Signatures());
            if (proof instanceof EnvelopedSignatureVerifier.Unavailable)
                return SamlLogoutRequestResult.Unavailable.INSTANCE;
            if (!(proof instanceof EnvelopedSignatureVerifier.Verified))
                return SamlLogoutRequestResult.Rejected.INSTANCE;
            return acceptLogoutRequestDocument(accepted.getDocument().getDocumentElement(), message.relayState(),
                    identityProvider, endpoint, true);
        }, SamlServiceProvider::outcome);
    }

    private @NonNull SamlLogoutRequestResult acceptLogoutRequestDocument(@Nullable Element root,
            @Nullable String relayState, @NonNull SamlIdentityProvider identityProvider,
            @NonNull URI logoutEndpoint, boolean enveloped) {
        if (root == null || !SamlResponseStructure.PROTOCOL.equals(root.getNamespaceURI())
                || !"LogoutRequest".equals(root.getLocalName())
                || !SamlResponseSemantics.scalarDeclarationAllowed(root,
                        SamlResponseStructure.PROTOCOL, "LogoutRequestType")
                || !"2.0".equals(root.getAttributeNS(null, "Version"))
                || !logoutEndpoint.toASCIIString().equals(root.getAttributeNS(null, "Destination")))
            return SamlLogoutRequestResult.Rejected.INSTANCE;
        String id = root.getAttributeNS(null, "ID");
        if (id.length() > 256 || !XmlNcName.valid(id)) return SamlLogoutRequestResult.Rejected.INSTANCE;
        Instant now;
        try { now = clock.instant(); }
        catch (RuntimeException exception) { return SamlLogoutRequestResult.Unavailable.INSTANCE; }
        Instant issued = SamlDateTime.parse(root.getAttributeNS(null, "IssueInstant"));
        Instant replayExpiry = logoutReplayExpiry(issued, now);
        if (replayExpiry == null)
            return SamlLogoutRequestResult.Rejected.INSTANCE;
        if (root.hasAttributeNS(null, "NotOnOrAfter")) {
            Instant expires = SamlDateTime.parse(root.getAttributeNS(null, "NotOnOrAfter"));
            // Only narrows the age window above, so replayExpiry outlives it at any configured skew.
            Instant latest = expires == null ? null : plus(expires, clockSkew);
            if (latest == null || !now.isBefore(latest)) return SamlLogoutRequestResult.Rejected.INSTANCE;
        }
        Element issuer = null;
        Element subject = null;
        List<String> sessionIndexes = new ArrayList<>();
        int phase = 0;
        boolean signatureSeen = false;
        for (Node child = root.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (!(child instanceof Element element)) {
                if (!ignorableStructuralNode(child)) return SamlLogoutRequestResult.Rejected.INSTANCE;
                continue;
            }
            if (enveloped && phase == 1 && !signatureSeen
                    && "http://www.w3.org/2000/09/xmldsig#".equals(element.getNamespaceURI())
                    && "Signature".equals(element.getLocalName())) {
                signatureSeen = true;
                continue;
            }
            if (SamlResponseStructure.ASSERTION.equals(element.getNamespaceURI())
                    && "Issuer".equals(element.getLocalName())) {
                if (phase != 0 || !SamlResponseSemantics.scalarDeclarationAllowed(element,
                        SamlResponseStructure.ASSERTION, "NameIDType"))
                    return SamlLogoutRequestResult.Rejected.INSTANCE;
                issuer = element;
                phase = 1;
            } else if (SamlResponseStructure.ASSERTION.equals(element.getNamespaceURI())
                    && ("NameID".equals(element.getLocalName()) || "EncryptedID".equals(element.getLocalName()))) {
                if (phase != 1) return SamlLogoutRequestResult.Rejected.INSTANCE;
                subject = element;
                phase = 2;
            } else if (SamlResponseStructure.PROTOCOL.equals(element.getNamespaceURI())
                    && "SessionIndex".equals(element.getLocalName())) {
                if (phase != 2 || !SamlResponseSemantics.scalarDeclarationAllowed(element,
                        "http://www.w3.org/2001/XMLSchema", "string"))
                    return SamlLogoutRequestResult.Rejected.INSTANCE;
                String value = textOnly(element);
                if (value == null || value.isEmpty() || value.length() > 2048
                        || sessionIndexes.size() >= 32) return SamlLogoutRequestResult.Rejected.INSTANCE;
                sessionIndexes.add(value);
            } else return SamlLogoutRequestResult.Rejected.INSTANCE;
        }
        if (signatureSeen != enveloped || issuer == null || subject == null || !identityProvider.getEntityId().equals(textOnly(issuer)))
            return SamlLogoutRequestResult.Rejected.INSTANCE;
        String format = issuer.getAttributeNS(null, "Format");
        if (!format.isEmpty() && !"urn:oasis:names:tc:SAML:2.0:nameid-format:entity".equals(format))
            return SamlLogoutRequestResult.Rejected.INSTANCE;
        boolean encrypted = "EncryptedID".equals(subject.getLocalName());
        SamlNameId nameId = encrypted ? null : logoutNameId(subject);
        if (encrypted ? decryptionCredentials.isEmpty() || !encryptedIdShapeAllowed(subject) : nameId == null)
            return SamlLogoutRequestResult.Rejected.INSTANCE;
        String replayKey;
        try { replayKey = logoutReplayKey(identityProvider, SamlRedirectBindingMessage.Kind.REQUEST, id); }
        catch (NoSuchAlgorithmException exception) { return SamlLogoutRequestResult.Unavailable.INSTANCE; }
        SamlReplayCache.MarkResult mark;
        try { mark = replayCache.markIfAbsent(identityProvider.getConnectionId(), replayKey,
                replayExpiry, replayBudget); }
        catch (RuntimeException exception) { return SamlLogoutRequestResult.Indeterminate.INSTANCE; }
        if (mark == null || mark == SamlReplayCache.MarkResult.INDETERMINATE)
            return SamlLogoutRequestResult.Indeterminate.INSTANCE;
        if (mark == SamlReplayCache.MarkResult.ALREADY_PRESENT)
            return SamlLogoutRequestResult.Rejected.INSTANCE;
        if (mark != SamlReplayCache.MarkResult.MARKED)
            return SamlLogoutRequestResult.Unavailable.INSTANCE;
        if (encrypted) {
            // Admission comes first, so a captured message buys private-key work at most once. The message
            // signature covered the ciphertext, as a Response signature does for an encrypted assertion.
            Element decrypted = SamlInboundResponse.openEncryptedId(subject, decryptionKeys(), true,
                    identityProvider.allowAesCbcEncryption(), random);
            nameId = decrypted == null ? null : logoutNameId(decrypted);
        }
        if (nameId == null) return SamlLogoutRequestResult.Rejected.INSTANCE;
        return new SamlLogoutRequestResult.Accepted(new SamlLogoutRequest(identityProvider.getConnectionId(),
                entityId, identityProvider.getEntityId(), id, relayState, nameId, sessionIndexes));
    }

    /** Applies every logout NameID check, whether the element arrived in plain form or was decrypted. */
    private static @Nullable SamlNameId logoutNameId(@NonNull Element nameId) {
        if (!SamlResponseSemantics.scalarDeclarationAllowed(nameId, SamlResponseStructure.ASSERTION, "NameIDType"))
            return null;
        String name = textOnly(nameId);
        if (name == null || name.isEmpty() || name.length() > 4096) return null;
        String format = optionalNameIdField(nameId, "Format");
        String nameQualifier = optionalNameIdField(nameId, "NameQualifier");
        String spQualifier = optionalNameIdField(nameId, "SPNameQualifier");
        String spProvidedId = optionalNameIdField(nameId, "SPProvidedID");
        if (longField(format) || longField(nameQualifier) || longField(spQualifier) || longField(spProvidedId))
            return null;
        return new SamlNameId(name, format, nameQualifier, spQualifier, spProvidedId);
    }

    /** An EncryptedID holds one EncryptedData, then any EncryptedKey siblings, and nothing else. */
    private static boolean encryptedIdShapeAllowed(@NonNull Element encryptedId) {
        if (!SamlResponseSemantics.scalarDeclarationAllowed(encryptedId,
                SamlResponseStructure.ASSERTION, "EncryptedElementType")) return false;
        boolean dataSeen = false;
        for (Node child = encryptedId.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (!(child instanceof Element element)) {
                if (!ignorableStructuralNode(child)) return false;
                continue;
            }
            if (!XML_ENCRYPTION.equals(element.getNamespaceURI())
                    || !(dataSeen ? "EncryptedKey" : "EncryptedData").equals(element.getLocalName())) return false;
            dataSeen = true;
        }
        return dataSeen;
    }

    /**
     * Begins signed SP-initiated front-channel logout for a stored session reference.
     * The application saves the returned pending state in the initiating browser and ends its
     * local session before sending the redirect. A missing or failed IdP return never restores
     * that session.
     *
     * @param identityProvider approved IdP connection
     * @param session checked reference retained with the application session
     * @return signed Redirect and pending state, or a fixed failure
     * @since 1.0.0
     */
    public @NonNull SamlLogoutRedirectResult beginLogoutResult(@NonNull SamlIdentityProvider identityProvider,
            @NonNull SamlSessionReference session) {
        return observed(SamlObserver.Operation.BEGIN_LOGOUT, identityProvider, SamlLogoutRedirectResult.Unavailable.INSTANCE,
                () -> beginLogoutInternal(identityProvider, session), SamlServiceProvider::outcome);
    }

    private @NonNull SamlLogoutRedirectResult beginLogoutInternal(@NonNull SamlIdentityProvider identityProvider,
            @NonNull SamlSessionReference session) {
        Objects.requireNonNull(identityProvider);
        Objects.requireNonNull(session);
        URI destination = identityProvider.redirectSingleLogoutService();
        if (singleLogoutServiceUrl == null || destination == null || signingKey == null
                || !safeLogoutEndpointQuery(destination)
                || !identityProvider.getConnectionId().equals(session.getIdentityProviderConnectionId())
                || !identityProvider.getEntityId().equals(session.getIdentityProviderEntityId()))
            return SamlLogoutRedirectResult.Rejected.CONFIGURATION;
        try {
            Instant now = clock.instant();
            Instant expiry = now.plus(pendingLifetime);
            String id = SamlRedirectLogout.id(random);
            String relay = SamlRedirectLogout.relay(random);
            URI redirect = SamlRedirectLogout.request(destination, entityId, session, id, relay,
                    now, signingKey);
            if (redirect == null) return SamlLogoutRedirectResult.Unavailable.INSTANCE;
            PendingSamlAuthentication fields = new PendingSamlAuthentication(entityId, id, relay,
                    identityProvider.getConnectionId(), identityProvider.getEntityId(),
                    singleLogoutServiceUrl.toASCIIString(), now, expiry);
            return new SamlLogoutRedirectResult.Prepared(redirect, new PendingSamlLogout(fields));
        } catch (RuntimeException exception) { return SamlLogoutRedirectResult.Unavailable.INSTANCE; }
    }

    /**
     * Completes SP-initiated logout after authenticating browser pending state and the signed
     * IdP Redirect response. The application still owns its local session lifecycle.
     *
     * @param message parsed raw-query Redirect message
     * @param pendingSource source bound to the initiating browser
     * @param identityProvider approved IdP connection
     * @return verified IdP status or a fixed failure
     * @since 1.0.0
     */
    public @NonNull SamlLogoutResult completeLogoutResult(@NonNull SamlRedirectBindingMessage message,
            @NonNull PendingSamlLogoutSource pendingSource,
            @NonNull SamlIdentityProvider identityProvider) {
        return observed(SamlObserver.Operation.COMPLETE_LOGOUT, identityProvider, SamlLogoutResult.Unavailable.INSTANCE,
                result -> SamlLogoutResult.Indeterminate.INSTANCE, () -> completeLogoutInternal(message, pendingSource, identityProvider),
                SamlServiceProvider::outcome);
    }

    private @NonNull SamlLogoutResult completeLogoutInternal(@NonNull SamlRedirectBindingMessage message,
            @NonNull PendingSamlLogoutSource pendingSource,
            @NonNull SamlIdentityProvider identityProvider) {
        Objects.requireNonNull(message);
        Objects.requireNonNull(pendingSource);
        Objects.requireNonNull(identityProvider);
        if (message.getKind() != SamlRedirectBindingMessage.Kind.RESPONSE
                || singleLogoutServiceUrl == null
                || !message.verify(identityProvider.signingKeys(), identityProvider.allowSha1Signatures()))
            return SamlLogoutResult.Rejected.INSTANCE;
        SecureXmlParser.Result parsed = SecureXmlParser.parseResponse(message.xml());
        if (parsed instanceof SecureXmlParser.Result.Unavailable) return SamlLogoutResult.Unavailable.INSTANCE;
        if (!(parsed instanceof SecureXmlParser.Result.Accepted accepted)) return SamlLogoutResult.Rejected.INSTANCE;
        Element root = accepted.getDocument().getDocumentElement();
        return completeLogoutDocument(root, message.relayState(), pendingSource, identityProvider,
                Objects.requireNonNull(singleLogoutServiceUrl), false);
    }

    /**
     * Completes SP-initiated logout after verifying a POST response's exact-root XML signature.
     * Invalid signatures or response semantics never consume pending state. POST browser callbacks
     * require SameSite=None; Secure on the application-owned pending cookie. Clear that cookie after
     * a verified terminal status; rejected callbacks do not end a valid pending attempt.
     *
     * @param message parsed logout form message
     * @param pendingSource source bound to the initiating browser
     * @param identityProvider approved IdP connection
     * @return verified IdP status or a fixed failure
     * @since 1.0.0
     */
    public @NonNull SamlLogoutResult completeLogoutResult(@NonNull SamlPostBindingMessage message,
            @NonNull PendingSamlLogoutSource pendingSource, @NonNull SamlIdentityProvider identityProvider) {
        return observed(SamlObserver.Operation.COMPLETE_LOGOUT, identityProvider, SamlLogoutResult.Unavailable.INSTANCE,
                result -> SamlLogoutResult.Indeterminate.INSTANCE, () -> {
            Objects.requireNonNull(message);
            Objects.requireNonNull(pendingSource);
            Objects.requireNonNull(identityProvider);
            URI endpoint = postSingleLogoutServiceUrl;
            if (endpoint == null || message.getKind() != SamlPostBindingMessage.Kind.RESPONSE)
                return SamlLogoutResult.Rejected.INSTANCE;
            SecureXmlParser.Result parsed = SecureXmlParser.parseResponse(message.xml());
            if (parsed instanceof SecureXmlParser.Result.Unavailable) return SamlLogoutResult.Unavailable.INSTANCE;
            if (!(parsed instanceof SecureXmlParser.Result.Accepted accepted)) return SamlLogoutResult.Rejected.INSTANCE;
            EnvelopedSignatureVerifier.Result proof = EnvelopedSignatureVerifier.verifyLogout(accepted,
                    identityProvider.signingKeys(), identityProvider.allowSha1Signatures());
            if (proof instanceof EnvelopedSignatureVerifier.Unavailable) return SamlLogoutResult.Unavailable.INSTANCE;
            if (!(proof instanceof EnvelopedSignatureVerifier.Verified)) return SamlLogoutResult.Rejected.INSTANCE;
            return completeLogoutDocument(accepted.getDocument().getDocumentElement(), message.relayState(),
                    pendingSource, identityProvider, endpoint, true);
        }, SamlServiceProvider::outcome);
    }

    private @NonNull SamlLogoutResult completeLogoutDocument(@Nullable Element root, @Nullable String relayState,
            @NonNull PendingSamlLogoutSource pendingSource, @NonNull SamlIdentityProvider identityProvider,
            @NonNull URI logoutEndpoint, boolean enveloped) {
        Instant now;
        try { now = clock.instant(); }
        catch (RuntimeException exception) { return SamlLogoutResult.Unavailable.INSTANCE; }
        if (root == null || !SamlResponseStructure.PROTOCOL.equals(root.getNamespaceURI())
                || !"LogoutResponse".equals(root.getLocalName())
                || !SamlResponseSemantics.scalarDeclarationAllowed(root,
                        SamlResponseStructure.PROTOCOL, "StatusResponseType")
                || !"2.0".equals(root.getAttributeNS(null, "Version"))
                || !logoutEndpoint.toASCIIString().equals(root.getAttributeNS(null, "Destination")))
            return SamlLogoutResult.Rejected.INSTANCE;
        String responseId = root.getAttributeNS(null, "ID");
        String inResponseTo = root.getAttributeNS(null, "InResponseTo");
        if (responseId.length() > 256 || !XmlNcName.valid(responseId)
                || inResponseTo.length() > 256 || !XmlNcName.valid(inResponseTo))
            return SamlLogoutResult.Rejected.INSTANCE;
        Instant issued = SamlDateTime.parse(root.getAttributeNS(null, "IssueInstant"));
        Instant replayExpiry = logoutReplayExpiry(issued, now);
        if (replayExpiry == null)
            return SamlLogoutResult.Rejected.INSTANCE;
        Element issuer = null;
        Element status = null;
        int phase = 0;
        boolean signatureSeen = false;
        for (Node child = root.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (!(child instanceof Element element)) {
                if (!ignorableStructuralNode(child)) return SamlLogoutResult.Rejected.INSTANCE;
                continue;
            }
            if (enveloped && phase == 1 && !signatureSeen
                    && "http://www.w3.org/2000/09/xmldsig#".equals(element.getNamespaceURI())
                    && "Signature".equals(element.getLocalName())) {
                signatureSeen = true;
                continue;
            }
            if (SamlResponseStructure.ASSERTION.equals(element.getNamespaceURI())
                    && "Issuer".equals(element.getLocalName())) {
                if (phase != 0 || !SamlResponseSemantics.scalarDeclarationAllowed(element,
                        SamlResponseStructure.ASSERTION, "NameIDType"))
                    return SamlLogoutResult.Rejected.INSTANCE;
                issuer = element;
                phase = 1;
            } else if (SamlResponseStructure.PROTOCOL.equals(element.getNamespaceURI())
                    && "Status".equals(element.getLocalName())) {
                if (phase != 1)
                    return SamlLogoutResult.Rejected.INSTANCE;
                status = element;
                phase = 2;
            } else return SamlLogoutResult.Rejected.INSTANCE;
        }
        if (signatureSeen != enveloped || issuer == null || status == null || !identityProvider.getEntityId().equals(textOnly(issuer)))
            return SamlLogoutResult.Rejected.INSTANCE;
        SamlResponseSemantics.Status checkedStatus = SamlResponseSemantics.inspectStatus(status);
        if (checkedStatus == null || (SamlLogoutStatus.SUCCESS.uri().equals(checkedStatus.primary())
                && !checkedStatus.plainSuccess() && !checkedStatus.partialLogout()))
            return SamlLogoutResult.Rejected.INSTANCE;
        String replayKey;
        try { replayKey = logoutReplayKey(identityProvider, SamlRedirectBindingMessage.Kind.RESPONSE,
                responseId); }
        catch (NoSuchAlgorithmException exception) { return SamlLogoutResult.Unavailable.INSTANCE; }
        // All document semantics are checked before touching pending state. The supplied predicate
        // authenticates and matches the exact pending record before the store atomically removes it.
        PendingSamlLogoutSource.Resolution resolved = pendingSource.resolve(clock, relayState, replayBudget,
                pending -> {
                    Instant current = clock.instant();
                    return logoutReplayExpiry(issued, current) != null
                        && entityId.equals(pending.spEntityId())
                        && logoutEndpoint.toASCIIString().equals(pending.acs())
                        && identityProvider.getConnectionId().equals(pending.connectionId())
                        && identityProvider.getEntityId().equals(pending.idpEntityId())
                        && current.isBefore(pending.expiresAt())
                        && sameHandle(pending.relayState(), relayState)
                        && pending.requestId().equals(inResponseTo);
                });
        if (resolved instanceof PendingSamlLogoutSource.Rejected) return SamlLogoutResult.Rejected.INSTANCE;
        if (resolved instanceof PendingSamlLogoutSource.Unavailable) return SamlLogoutResult.Unavailable.INSTANCE;
        if (resolved instanceof PendingSamlLogoutSource.Indeterminate)
            return SamlLogoutResult.Indeterminate.INSTANCE;
        boolean pendingConsumed = ((PendingSamlLogoutSource.Resolved) resolved).consumed();
        SamlReplayCache.MarkResult mark;
        try { mark = replayCache.markIfAbsent(identityProvider.getConnectionId(), replayKey,
                replayExpiry, replayBudget); }
        catch (RuntimeException exception) { return SamlLogoutResult.Indeterminate.INSTANCE; }
        if (mark == null || mark == SamlReplayCache.MarkResult.INDETERMINATE)
            return SamlLogoutResult.Indeterminate.INSTANCE;
        if (mark == SamlReplayCache.MarkResult.ALREADY_PRESENT)
            return pendingConsumed ? SamlLogoutResult.Indeterminate.INSTANCE : SamlLogoutResult.Rejected.INSTANCE;
        if (mark != SamlReplayCache.MarkResult.MARKED)
            return pendingConsumed ? SamlLogoutResult.Indeterminate.INSTANCE : SamlLogoutResult.Unavailable.INSTANCE;
        if (checkedStatus.plainSuccess()) return SamlLogoutResult.Succeeded.INSTANCE;
        return checkedStatus.partialLogout() ? SamlLogoutResult.StatusReceived.PARTIAL_LOGOUT
                : SamlLogoutResult.StatusReceived.NON_SUCCESS;
    }

    /**
     * Prepares a signed response after the application has handled a verified IdP-initiated
     * logout request. The application chooses the status based on its session termination result.
     *
     * @param request checked request returned by this SP
     * @param identityProvider approved IdP connection
     * @param status application-selected outcome
     * @return signed Redirect or fixed failure
     * @since 1.0.0
     */
    public @NonNull SamlLogoutResponseRedirectResult respondToLogoutRequestResult(
            @NonNull SamlLogoutRequest request, @NonNull SamlIdentityProvider identityProvider,
            @NonNull SamlLogoutStatus status) {
        return observed(SamlObserver.Operation.RESPOND_TO_LOGOUT_REQUEST, identityProvider, SamlLogoutResponseRedirectResult.Unavailable.INSTANCE,
                () -> respondToLogoutRequestInternal(request, identityProvider, status),
                SamlServiceProvider::outcome);
    }

    private @NonNull SamlLogoutResponseRedirectResult respondToLogoutRequestInternal(
            @NonNull SamlLogoutRequest request, @NonNull SamlIdentityProvider identityProvider,
            @NonNull SamlLogoutStatus status) {
        Objects.requireNonNull(request);
        Objects.requireNonNull(identityProvider);
        Objects.requireNonNull(status);
        URI destination = identityProvider.redirectSingleLogoutResponseService();
        if (singleLogoutServiceUrl == null || signingKey == null || destination == null
                || !safeLogoutEndpointQuery(destination)
                || !entityId.equals(request.spEntityId())
                || !identityProvider.getConnectionId().equals(request.getIdentityProviderConnectionId())
                || !identityProvider.getEntityId().equals(request.idpEntityId()))
            return SamlLogoutResponseRedirectResult.Rejected.INSTANCE;
        try {
            URI redirect = SamlRedirectLogout.response(destination, entityId,
                    SamlRedirectLogout.id(random), request.getRequestId(), request.relayState(),
                    clock.instant(), status, signingKey);
            return redirect == null ? SamlLogoutResponseRedirectResult.Unavailable.INSTANCE
                    : new SamlLogoutResponseRedirectResult.Prepared(redirect);
        } catch (RuntimeException exception) { return SamlLogoutResponseRedirectResult.Unavailable.INSTANCE; }
    }

    /**
     * Prepares a signed POST LogoutRequest and browser-bound pending state. Save pending state and
     * end the local session before sending the form; a failed IdP return never restores the session.
     *
     * @param identityProvider approved IdP connection
     * @param session checked reference retained with the application session
     * @return signed POST form and pending state, or a fixed failure
     * @since 1.0.0
     */
    public @NonNull SamlLogoutPostResult beginPostLogoutResult(@NonNull SamlIdentityProvider identityProvider,
            @NonNull SamlSessionReference session) {
        return observed(SamlObserver.Operation.BEGIN_LOGOUT, identityProvider, SamlLogoutPostResult.Unavailable.INSTANCE, () -> {
            Objects.requireNonNull(identityProvider);
            Objects.requireNonNull(session);
            URI destination = identityProvider.postSingleLogoutService();
            if (postSingleLogoutServiceUrl == null || destination == null || signingKey == null
                    || !safeLogoutEndpointQuery(destination)
                    || !identityProvider.getConnectionId().equals(session.getIdentityProviderConnectionId())
                    || !identityProvider.getEntityId().equals(session.getIdentityProviderEntityId()))
                return SamlLogoutPostResult.Rejected.CONFIGURATION;
            try {
                Instant now = clock.instant();
                Instant expiry = now.plus(pendingLifetime);
                String id = SamlRedirectLogout.id(random);
                String relay = SamlRedirectLogout.relay(random);
                SamlPostForm form = SamlPostLogout.request(destination, entityId, session, id, relay, now, signingKey);
                if (form == null) return SamlLogoutPostResult.Unavailable.INSTANCE;
                PendingSamlAuthentication fields = new PendingSamlAuthentication(entityId, id, relay,
                        identityProvider.getConnectionId(), identityProvider.getEntityId(),
                        postSingleLogoutServiceUrl.toASCIIString(), now, expiry);
                return new SamlLogoutPostResult.Prepared(form, new PendingSamlLogout(fields));
            } catch (RuntimeException exception) { return SamlLogoutPostResult.Unavailable.INSTANCE; }
        }, SamlServiceProvider::outcome);
    }

    /**
     * Prepares a signed POST response after the application handles a checked IdP logout request.
     *
     * @param request checked request returned by this SP
     * @param identityProvider approved IdP connection
     * @param status application-selected outcome
     * @return signed POST form or fixed failure
     * @since 1.0.0
     */
    public @NonNull SamlLogoutResponsePostResult respondToPostLogoutRequestResult(
            @NonNull SamlLogoutRequest request, @NonNull SamlIdentityProvider identityProvider,
            @NonNull SamlLogoutStatus status) {
        return observed(SamlObserver.Operation.RESPOND_TO_LOGOUT_REQUEST, identityProvider, SamlLogoutResponsePostResult.Unavailable.INSTANCE, () -> {
            Objects.requireNonNull(request);
            Objects.requireNonNull(identityProvider);
            Objects.requireNonNull(status);
            URI destination = identityProvider.postSingleLogoutResponseService();
            if (postSingleLogoutServiceUrl == null || signingKey == null || destination == null
                    || !safeLogoutEndpointQuery(destination) || !entityId.equals(request.spEntityId())
                    || !identityProvider.getConnectionId().equals(request.getIdentityProviderConnectionId())
                    || !identityProvider.getEntityId().equals(request.idpEntityId()))
                return SamlLogoutResponsePostResult.Rejected.INSTANCE;
            try {
                SamlPostForm form = SamlPostLogout.response(destination, entityId, SamlRedirectLogout.id(random),
                        request.getRequestId(), request.relayState(), clock.instant(), status, signingKey);
                return form == null ? SamlLogoutResponsePostResult.Unavailable.INSTANCE
                        : new SamlLogoutResponsePostResult.Prepared(form);
            } catch (RuntimeException exception) { return SamlLogoutResponsePostResult.Unavailable.INSTANCE; }
        }, SamlServiceProvider::outcome);
    }

    private <T> @NonNull T observed(SamlObserver.@NonNull Operation operation,
            @NonNull SamlIdentityProvider identityProvider, @NonNull T unavailable,
            @NonNull Supplier<@NonNull T> work,
            @NonNull Function<@NonNull T, SamlObserver.@NonNull Outcome> classify) {
        return observed(operation, identityProvider, unavailable, result -> unavailable, work, classify);
    }

    private <T> @NonNull T observed(SamlObserver.@NonNull Operation operation,
            @NonNull SamlIdentityProvider identityProvider, @NonNull T unavailable,
            @NonNull Function<@NonNull T, @NonNull T> retiredResult,
            @NonNull Supplier<@NonNull T> work,
            @NonNull Function<@NonNull T, SamlObserver.@NonNull Outcome> classify) {
        long started = System.nanoTime();
        ObserverDispatch.dispatch(observer, value -> value.willHandleOperation(operation));
        try {
            T result = identityProvider.isCurrent() ? work.get() : unavailable;
            SamlObserver.Outcome outcome = classify.apply(result);
            boolean releasesResult = outcome == SamlObserver.Outcome.SUCCEEDED || outcome == SamlObserver.Outcome.STATUS_RECEIVED;
            if (releasesResult && !canRelease(result, identityProvider)) {
                result = retiredResult.apply(result);
                outcome = classify.apply(result);
                releasesResult = false;
            }
            SamlObserver.Outcome terminal = outcome;
            Duration elapsed = Duration.ofNanos(Math.max(0, System.nanoTime() - started));
            ObserverDispatch.dispatch(observer, value -> value.didHandleOperation(operation, terminal, elapsed));
            // The observer can block or a replacement can publish while it runs.
            return releasesResult && !canRelease(result, identityProvider) ? retiredResult.apply(result) : result;
        } catch (RuntimeException exception) {
            Duration elapsed = Duration.ofNanos(Math.max(0, System.nanoTime() - started));
            ObserverDispatch.dispatch(observer, value -> value.didHandleOperation(
                    operation, SamlObserver.Outcome.FAILED, elapsed));
            throw exception;
        }
    }

    private boolean canRelease(@NonNull Object result, @NonNull SamlIdentityProvider identityProvider) {
        if (result instanceof SamlAuthenticationResult.Succeeded success) {
            try {
                return identityProvider.isCurrent() && clock.instant().isBefore(success.getAuthentication().getAssertionExpiresAt());
            } catch (RuntimeException unavailable) {
                return false;
            }
        }
        PendingSamlAuthentication pending;
        if (result instanceof SamlAuthenticationRequestResult.Prepared redirect)
            pending = redirect.getPendingAuthentication();
        else if (result instanceof SamlAuthenticationRequestResult.PostPrepared post)
            pending = post.getPendingAuthentication();
        else if (result instanceof SamlLogoutRedirectResult.Prepared redirect)
            pending = redirect.getPendingLogout().record();
        else if (result instanceof SamlLogoutPostResult.Prepared post)
            pending = post.getPendingLogout().record();
        else return identityProvider.isCurrent();

        try {
            Instant now = clock.instant();
            return !now.isBefore(pending.issuedAt()) && now.isBefore(pending.expiresAt())
                    && identityProvider.isCurrent();
        } catch (RuntimeException exception) {
            return false;
        }
    }

    private static SamlObserver.@NonNull Outcome outcome(@NonNull SamlAuthenticationRequestResult result) {
        if (result instanceof SamlAuthenticationRequestResult.Prepared
                || result instanceof SamlAuthenticationRequestResult.PostPrepared)
            return SamlObserver.Outcome.SUCCEEDED;
        if (result instanceof SamlAuthenticationRequestResult.Rejected) return SamlObserver.Outcome.REJECTED;
        if (result instanceof SamlAuthenticationRequestResult.Unavailable) return SamlObserver.Outcome.UNAVAILABLE;
        throw new IllegalStateException("Unclassified SAML authentication request result");
    }

    static SamlObserver.@NonNull Outcome outcome(@NonNull SamlAuthenticationResult result) {
        if (result instanceof SamlAuthenticationResult.Succeeded) return SamlObserver.Outcome.SUCCEEDED;
        if (result instanceof SamlAuthenticationResult.StatusReceived) return SamlObserver.Outcome.STATUS_RECEIVED;
        if (result instanceof SamlAuthenticationResult.Rejected) return SamlObserver.Outcome.REJECTED;
        if (result instanceof SamlAuthenticationResult.Unavailable) return SamlObserver.Outcome.UNAVAILABLE;
        if (result instanceof SamlAuthenticationResult.Indeterminate) return SamlObserver.Outcome.INDETERMINATE;
        throw new IllegalStateException("Unclassified SAML authentication result");
    }

    static SamlObserver.@NonNull Outcome outcome(@NonNull SamlLogoutRequestResult result) {
        if (result instanceof SamlLogoutRequestResult.Accepted) return SamlObserver.Outcome.SUCCEEDED;
        if (result instanceof SamlLogoutRequestResult.Rejected) return SamlObserver.Outcome.REJECTED;
        if (result instanceof SamlLogoutRequestResult.Unavailable) return SamlObserver.Outcome.UNAVAILABLE;
        if (result instanceof SamlLogoutRequestResult.Indeterminate) return SamlObserver.Outcome.INDETERMINATE;
        throw new IllegalStateException("Unclassified SAML logout request result");
    }

    static SamlObserver.@NonNull Outcome outcome(@NonNull SamlLogoutRedirectResult result) {
        if (result instanceof SamlLogoutRedirectResult.Prepared) return SamlObserver.Outcome.SUCCEEDED;
        if (result instanceof SamlLogoutRedirectResult.Rejected) return SamlObserver.Outcome.REJECTED;
        if (result instanceof SamlLogoutRedirectResult.Unavailable) return SamlObserver.Outcome.UNAVAILABLE;
        throw new IllegalStateException("Unclassified SAML logout redirect result");
    }

    static SamlObserver.@NonNull Outcome outcome(@NonNull SamlLogoutResult result) {
        if (result instanceof SamlLogoutResult.Succeeded) return SamlObserver.Outcome.SUCCEEDED;
        if (result instanceof SamlLogoutResult.StatusReceived) return SamlObserver.Outcome.STATUS_RECEIVED;
        if (result instanceof SamlLogoutResult.Rejected) return SamlObserver.Outcome.REJECTED;
        if (result instanceof SamlLogoutResult.Unavailable) return SamlObserver.Outcome.UNAVAILABLE;
        if (result instanceof SamlLogoutResult.Indeterminate) return SamlObserver.Outcome.INDETERMINATE;
        throw new IllegalStateException("Unclassified SAML logout result");
    }

    static SamlObserver.@NonNull Outcome outcome(@NonNull SamlLogoutResponseRedirectResult result) {
        if (result instanceof SamlLogoutResponseRedirectResult.Prepared) return SamlObserver.Outcome.SUCCEEDED;
        if (result instanceof SamlLogoutResponseRedirectResult.Rejected) return SamlObserver.Outcome.REJECTED;
        if (result instanceof SamlLogoutResponseRedirectResult.Unavailable) return SamlObserver.Outcome.UNAVAILABLE;
        throw new IllegalStateException("Unclassified SAML logout response result");
    }

    static SamlObserver.@NonNull Outcome outcome(@NonNull SamlLogoutPostResult result) {
        if (result instanceof SamlLogoutPostResult.Prepared) return SamlObserver.Outcome.SUCCEEDED;
        if (result instanceof SamlLogoutPostResult.Rejected) return SamlObserver.Outcome.REJECTED;
        if (result instanceof SamlLogoutPostResult.Unavailable) return SamlObserver.Outcome.UNAVAILABLE;
        throw new IllegalStateException("Unclassified SAML logout POST result");
    }

    static SamlObserver.@NonNull Outcome outcome(@NonNull SamlLogoutResponsePostResult result) {
        if (result instanceof SamlLogoutResponsePostResult.Prepared) return SamlObserver.Outcome.SUCCEEDED;
        if (result instanceof SamlLogoutResponsePostResult.Rejected) return SamlObserver.Outcome.REJECTED;
        if (result instanceof SamlLogoutResponsePostResult.Unavailable) return SamlObserver.Outcome.UNAVAILABLE;
        throw new IllegalStateException("Unclassified SAML logout POST response result");
    }

    private @NonNull String logoutReplayKey(@NonNull SamlIdentityProvider idp,
            SamlRedirectBindingMessage.@NonNull Kind kind, @NonNull String messageId)
            throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (String value : List.of("saml-logout-replay", kind.name(), entityId, idp.getConnectionId(),
                idp.getEntityId(), messageId)) {
            byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
            digest.update(ByteBuffer.allocate(4).putInt(bytes.length).array());
            digest.update(bytes);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest.digest());
    }

    private @Nullable Instant logoutReplayExpiry(@Nullable Instant issued, @NonNull Instant now) {
        if (issued == null) return null;
        Instant latestIssue = plus(now, clockSkew);
        Instant ageEnd = plus(issued, maximumResponseAge);
        Instant acceptanceExpiry = ageEnd == null ? null : plus(ageEnd, clockSkew);
        if (latestIssue == null || acceptanceExpiry == null || issued.isAfter(latestIssue)
                || !now.isBefore(acceptanceExpiry)) return null;
        // Replay keys span bindings and time policies. Retain a successful admission until no
        // supported SP policy can accept this signed message, even during configuration rollover.
        Instant maximumAgeEnd = plus(issued, SamlResponseSemantics.MAXIMUM_CONFIGURED_RESPONSE_AGE);
        return maximumAgeEnd == null ? null : plus(maximumAgeEnd, SamlResponseSemantics.MAXIMUM_CONFIGURED_SKEW);
    }

    private static @Nullable Instant plus(@NonNull Instant instant, @NonNull Duration duration) {
        try { return instant.plus(duration); }
        catch (DateTimeException | ArithmeticException exception) { return null; }
    }

    private static @Nullable String optionalNameIdField(@NonNull Element nameId, @NonNull String field) {
        return nameId.hasAttributeNS(null, field) ? nameId.getAttributeNS(null, field) : null;
    }

    private static boolean longField(@Nullable String value) {
        return value != null && value.length() > 2048;
    }

    private @NonNull SamlAuthenticationResult statusResult(SamlInboundResponse.@NonNull Accepted inbound,
            @NonNull PendingSamlAuthentication pending, @NonNull SamlIdentityProvider idp,
            @NonNull Instant now) {
        SamlResponseStructure.Shape shape = inbound.shape();
        if (shape.getEncryptedAssertion() != null)
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.MESSAGE);
        Element response = shape.getResponse();
        if (!SamlResponseSemantics.validResponseEnvelope(response))
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.MESSAGE);
        if (!pending.requestId().equals(response.getAttributeNS(null, "InResponseTo")))
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.REQUEST_BINDING);
        Element issuer = shape.getIssuer();
        if (issuer == null || !SamlResponseSemantics.scalarDeclarationAllowed(issuer,
                SamlResponseStructure.ASSERTION, "NameIDType")
                || (!issuer.getAttributeNS(null, "Format").isEmpty()
                    && !"urn:oasis:names:tc:SAML:2.0:nameid-format:entity".equals(
                            issuer.getAttributeNS(null, "Format")))
                || !idp.getEntityId().equals(textOnly(issuer)))
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.ISSUER);
        String destination = response.getAttributeNS(null, "Destination");
        if (!destination.isEmpty() && !assertionConsumerServiceUrl.toASCIIString().equals(destination))
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.DESTINATION);
        EnvelopedSignatureVerifier.Result proof = SamlInboundResponse.verifyStatusSignature(inbound,
                idp.signingKeys(), idp.allowSha1Signatures());
        if (proof instanceof EnvelopedSignatureVerifier.Unavailable)
            return SamlAuthenticationResult.Unavailable.INSTANCE;
        if (proof instanceof EnvelopedSignatureVerifier.Rejected)
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.SIGNATURE);
        boolean authenticated = proof instanceof EnvelopedSignatureVerifier.Verified;
        if (authenticated && destination.isEmpty())
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.DESTINATION);
        Instant issued = SamlDateTime.parse(response.getAttributeNS(null, "IssueInstant"));
        Instant latestIssue = plus(now, clockSkew);
        Instant ageEnd = issued == null ? null : plus(issued, maximumResponseAge);
        Instant expiry = ageEnd == null ? null : plus(ageEnd, clockSkew);
        if (issued == null || latestIssue == null || expiry == null
                || issued.isAfter(latestIssue) || now.isAfter(expiry))
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.RESPONSE_AGE);
        SamlResponseSemantics.Status status = SamlResponseSemantics.inspectStatus(shape.getStatus());
        if (status == null || SamlLogoutStatus.SUCCESS.uri().equals(status.primary()))
            return new SamlAuthenticationResult.Rejected(SamlAuthenticationResult.Reason.MESSAGE);
        String code = status.authenticationCode();
        SamlAuthenticationResult.StatusCode classification = switch (code) {
            case "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed" ->
                    SamlAuthenticationResult.StatusCode.AUTHN_FAILED;
            case "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext" ->
                    SamlAuthenticationResult.StatusCode.NO_AUTHN_CONTEXT;
            case "urn:oasis:names:tc:SAML:2.0:status:RequestDenied" ->
                    SamlAuthenticationResult.StatusCode.REQUEST_DENIED;
            case "urn:oasis:names:tc:SAML:2.0:status:Requester" ->
                    SamlAuthenticationResult.StatusCode.REQUESTER;
            case "urn:oasis:names:tc:SAML:2.0:status:Responder" ->
                    SamlAuthenticationResult.StatusCode.RESPONDER;
            case "urn:oasis:names:tc:SAML:2.0:status:VersionMismatch" ->
                    SamlAuthenticationResult.StatusCode.VERSION_MISMATCH;
            default -> SamlAuthenticationResult.StatusCode.OTHER;
        };
        return new SamlAuthenticationResult.StatusReceived(classification, authenticated);
    }

    static @Nullable String textOnly(@NonNull Element element) {
        StringBuilder text = new StringBuilder();
        for (Node child = element.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child.getNodeType() != Node.TEXT_NODE) return null;
            text.append(child.getNodeValue());
        }
        return text.toString();
    }

    private static boolean ignorableStructuralNode(@NonNull Node node) {
        if (node.getNodeType() == Node.COMMENT_NODE || node.getNodeType() == Node.PROCESSING_INSTRUCTION_NODE)
            return true;
        if (node.getNodeType() != Node.TEXT_NODE) return false;
        String value = node.getNodeValue();
        if (value == null) return false;
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (character != ' ' && character != '\t' && character != '\r' && character != '\n') return false;
        }
        return true;
    }

    private static SamlAuthenticationResult.@NonNull Reason map(SamlResponseSemantics.@NonNull Reason reason) {
        return switch (reason) {
            case PENDING -> SamlAuthenticationResult.Reason.PENDING;
            case COVERAGE -> SamlAuthenticationResult.Reason.SIGNATURE;
            case ISSUER -> SamlAuthenticationResult.Reason.ISSUER;
            case DESTINATION -> SamlAuthenticationResult.Reason.DESTINATION;
            case REQUEST_BINDING -> SamlAuthenticationResult.Reason.REQUEST_BINDING;
            case STATUS -> SamlAuthenticationResult.Reason.STATUS;
            case SUBJECT -> SamlAuthenticationResult.Reason.SUBJECT;
            case CONFIRMATION -> SamlAuthenticationResult.Reason.CONFIRMATION;
            case CONDITIONS -> SamlAuthenticationResult.Reason.CONDITIONS;
            case AUTHN_STATEMENT -> SamlAuthenticationResult.Reason.AUTHN_STATEMENT;
            case RESPONSE_AGE -> SamlAuthenticationResult.Reason.RESPONSE_AGE;
            case REPLAYED -> SamlAuthenticationResult.Reason.REPLAYED;
            case ASSERTION_SHAPE -> SamlAuthenticationResult.Reason.ASSERTION_SHAPE;
        };
    }

    private static boolean sameHandle(@NonNull String expected, @Nullable String actual) {
        return actual != null && MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                actual.getBytes(StandardCharsets.UTF_8));
    }

    private static boolean validReceiver(@NonNull URI endpoint) {
        return SamlIdentityProviderMetadata.isHttpsEndpoint(endpoint)
                && PendingSamlAuthenticationCodec.fitsText(endpoint.toString(), 2048)
                && PendingSamlAuthenticationCodec.fitsText(endpoint.toASCIIString(), 2048);
    }

    private static boolean safeLogoutEndpointQuery(@NonNull URI endpoint) {
        String query = endpoint.getRawQuery();
        return query == null || (!query.isEmpty() && SamlRedirectAuthnRequest.safeEndpointQuery(query));
    }

    @Nullable SamlCredential signingCredential() { return signingCredential; }
    @NonNull List<@NonNull SamlCredential> decryptionCredentials() { return decryptionCredentials; }
    private @NonNull List<@NonNull PrivateKey> decryptionKeys() {
        List<PrivateKey> keys = new ArrayList<>();
        for (SamlCredential credential : decryptionCredentials) keys.add(credential.privateKey());
        return List.copyOf(keys);
    }
    @NonNull String entityId() { return entityId; }
    @NonNull URI assertionConsumerServiceUrl() { return assertionConsumerServiceUrl; }
    @Nullable URI singleLogoutServiceUrl() { return singleLogoutServiceUrl; }
    @Nullable URI postSingleLogoutServiceUrl() { return postSingleLogoutServiceUrl; }

    /**
     * Redacts configuration and keys.
     *
     * @since 1.0.0
     */
    @Override public @NonNull String toString() { return "SamlServiceProvider{<redacted>}"; }

    /**
     * Mutable configuration before creating an immutable SP.
     *
     * @since 1.0.0
     */
    @NotThreadSafe
    @CheckReturnValue
    public static final class Builder {
        private final @NonNull String entityId;
        private @Nullable URI assertionConsumerServiceUrl;
        private @Nullable URI singleLogoutServiceUrl;
        private @Nullable URI postSingleLogoutServiceUrl;
        private @Nullable SamlReplayCache replayCache;
        private @Nullable PrivateKey signingKey;
        private @Nullable SamlCredential signingCredential;
        private @NonNull List<@NonNull SamlCredential> decryptionCredentials = List.of();
        private @NonNull Clock clock = Clock.systemUTC();
        private @NonNull SecureRandom random = new SecureRandom();
        private @NonNull Duration clockSkew = Duration.ofMinutes(3);
        private @NonNull Duration maximumResponseAge = Duration.ofMinutes(5);
        private @NonNull Duration pendingLifetime = Duration.ofMinutes(5);
        private @NonNull Duration replayBudget = Duration.ofSeconds(5);
        private @NonNull SamlObserver observer = SamlObserver.disabledInstance();
        private boolean acknowledgeGlobalSecureValidationDisabled;

        private Builder(@NonNull String entityId) { this.entityId = entityId; }

        /**
         * Configures this option.
         *
         * @param value HTTPS ACS URL, at most 2048 characters in ASCII URI form
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder assertionConsumerServiceUrl(@Nullable URI value) {
            this.assertionConsumerServiceUrl = value;
            return this;
        }
        /**
         * Configures the public SP HTTP-Redirect logout receiver.
         *
         * @param value HTTPS logout URI of at most 2048 ASCII URI characters, or null to disable Redirect logout
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder singleLogoutServiceUrl(@Nullable URI value) {
            this.singleLogoutServiceUrl = value;
            return this;
        }
        /**
         * Configures the public SP HTTP-POST logout receiver.
         *
         * @param value HTTPS logout URI of at most 2048 ASCII URI characters, or null to disable POST logout
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder postSingleLogoutServiceUrl(@Nullable URI value) {
            this.postSingleLogoutServiceUrl = value;
            return this;
        }
        /**
         * Configures this option.
         *
         * @param value explicitly selected replay cache
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder replayCache(@Nullable SamlReplayCache value) {
            this.replayCache = value;
            return this;
        }
        /**
         * Configures this option.
         *
         * @param value optional RSA signing key for authentication and logout messages
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder signingPrivateKey(@Nullable PrivateKey value) {
            this.signingKey = value;
            this.signingCredential = null;
            return this;
        }
        /**
         * Configures a signing key and certificate for requests and metadata.
         *
         * @param value signing credential, or null to clear
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder signingCredential(@Nullable SamlCredential value) {
            this.signingCredential = value;
            this.signingKey = value == null ? null : value.privateKey();
            return this;
        }
        /**
         * Configures the credentials that decrypt assertions, the NameID in an assertion and the NameID in
         * an IdP-initiated logout request, including rollover keys.
         *
         * @param value credentials, or null to clear
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder decryptionCredentials(
                @Nullable List<@NonNull SamlCredential> value) {
            this.decryptionCredentials = value == null ? List.of() : List.copyOf(value);
            return this;
        }
        /**
         * Configures this option.
         *
         * @param value validation clock, or null to reset to system UTC
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder clock(@Nullable Clock value) {
            this.clock = value == null ? Clock.systemUTC() : value;
            return this;
        }
        /**
         * Configures this option.
         *
         * @param value cryptographic random source, or null for a new default
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder random(@Nullable SecureRandom value) {
            this.random = value == null ? new SecureRandom() : value;
            return this;
        }
        /**
         * Sets the allowance for clock differences in the time checks on assertions and logout
         * messages, including a logout request's {@code NotOnOrAfter}.
         *
         * @param value skew from zero to five minutes, or null for three minutes
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder clockSkew(@Nullable Duration value) {
            this.clockSkew = value == null ? Duration.ofMinutes(3) : value;
            return this;
        }
        /**
         * Configures this option.
         *
         * @param value assertion age from one second to fifteen minutes, or null for five minutes
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder maximumResponseAge(@Nullable Duration value) {
            this.maximumResponseAge = value == null ? Duration.ofMinutes(5) : value;
            return this;
        }
        /**
         * Configures this option.
         *
         * @param value pending lifetime from one second to fifteen minutes, or null for five minutes
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder pendingAuthenticationLifetime(@Nullable Duration value) {
            this.pendingLifetime = value == null ? Duration.ofMinutes(5) : value;
            return this;
        }
        /**
         * Configures this option.
         *
         * @param value replay operation budget from one millisecond to thirty seconds
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder replayBudget(@Nullable Duration value) {
            this.replayBudget = value == null ? Duration.ofSeconds(5) : value;
            return this;
        }

        /**
         * Configures redacted caller-thread SAML events; null restores the disabled observer.
         *
         * @param value observer, or null to disable events
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder observer(@Nullable SamlObserver value) {
            this.observer = value == null ? SamlObserver.disabledInstance() : value;
            return this;
        }

        /**
         * Acknowledges that this JVM globally disables XML-signature secure validation. Revetsec
         * still sets secure validation on each verification context and enforces its own signature
         * shape and algorithm allowlists. The setting is reported to the observer at build time.
         *
         * @param value true to acknowledge; false or null restores the safe default
         * @return this builder
         * @since 1.0.0
         */
        @CheckReturnValue public @NonNull Builder acknowledgeGlobalSecureValidationDisabled(
                @Nullable Boolean value) {
            this.acknowledgeGlobalSecureValidationDisabled = Boolean.TRUE.equals(value);
            return this;
        }

        /**
         * Returns this value.
         *
         * @return immutable SP configuration
         * @since 1.0.0
         */
        public @NonNull SamlServiceProvider build() {
            String globalSecureValidation = System.getProperty(XML_DSIG_SECURE_VALIDATION);
            boolean globallyDisabled = globalSecureValidation != null
                    && !"true".equalsIgnoreCase(globalSecureValidation);
            if (globallyDisabled && !acknowledgeGlobalSecureValidationDisabled)
                throw new IllegalStateException("Global XML signature secure validation is disabled; "
                        + "set acknowledgeGlobalSecureValidationDisabled(true) to accept this runtime");
            URI acs = assertionConsumerServiceUrl;
            if (acs == null || !validReceiver(acs))
                throw new IllegalStateException("HTTPS ACS URL is required");
            if (singleLogoutServiceUrl != null
                    && (!validReceiver(singleLogoutServiceUrl) || singleLogoutServiceUrl.getRawQuery() != null))
                throw new IllegalStateException("Invalid HTTPS SAML logout URL");
            if (postSingleLogoutServiceUrl != null
                    && (!validReceiver(postSingleLogoutServiceUrl) || !safeLogoutEndpointQuery(postSingleLogoutServiceUrl)))
                throw new IllegalStateException("Invalid HTTPS SAML POST logout URL");
            if ((singleLogoutServiceUrl != null || postSingleLogoutServiceUrl != null) && signingKey == null)
                throw new IllegalStateException("SAML logout requires a signing key");
            if (replayCache == null) throw new IllegalStateException("SAML replay cache is required");
            if (decryptionCredentials.size() > 4)
                throw new IllegalStateException("Too many SAML decryption credentials");
            if (signingKey != null && (!(signingKey instanceof RSAPrivateKey rsa)
                    || rsa.getModulus().bitLength() < 2048))
                throw new IllegalStateException("Unsupported or weak SAML signing key");
            if (clockSkew.isNegative()
                    || clockSkew.compareTo(SamlResponseSemantics.MAXIMUM_CONFIGURED_SKEW) > 0
                    || maximumResponseAge.compareTo(Duration.ofSeconds(1)) < 0
                    || maximumResponseAge.compareTo(
                            SamlResponseSemantics.MAXIMUM_CONFIGURED_RESPONSE_AGE) > 0
                    || pendingLifetime.compareTo(Duration.ofSeconds(1)) < 0
                    || pendingLifetime.compareTo(Duration.ofMinutes(15)) > 0
                    || replayBudget.compareTo(Duration.ofMillis(1)) < 0
                    || replayBudget.compareTo(Duration.ofSeconds(30)) > 0)
                throw new IllegalStateException("Invalid SAML time policy");
            SamlServiceProvider provider = new SamlServiceProvider(this);
            if (globallyDisabled)
                ObserverDispatch.dispatch(observer,
                        SamlObserver::didAcknowledgeGlobalSecureValidationDisabled);
            return provider;
        }
    }
}
