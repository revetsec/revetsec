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

package example;

import org.jspecify.annotations.NonNull;

import com.revetsec.BrowserBinding;
import com.revetsec.BrowserRequestOriginPolicy;
import com.revetsec.BrowserRequestOriginResult;
import com.revetsec.ConfigurationDiagnostic;
import com.revetsec.KeyImportException;
import com.revetsec.KeyImports;
import com.revetsec.OperationBinding;
import com.revetsec.oauth.server.OAuthServerResponse;
import com.revetsec.oauth.server.OAuthAuthorizationServer;
import com.revetsec.oauth.server.OAuthServerInteraction;
import com.revetsec.oauth.server.OAuthAuthorizationResult;
import com.revetsec.oauth.server.OAuthTokenResult;
import com.revetsec.oauth.server.OAuthRevocationResult;
import com.revetsec.oauth.server.OAuthIntrospectionResult;
import com.revetsec.oauth.server.OAuthIssuerAccessTokenResult;
import com.revetsec.oauth.server.OAuthIssuerClientAccessTokenResult;
import com.revetsec.oauth.server.OAuthServerException;
import com.revetsec.oauth.server.OAuthServerValidationException;
import com.revetsec.oauth.server.OAuthServerStoreException;
import com.revetsec.oauth.server.OAuthServerTransportException;
import com.revetsec.oauth.server.OAuthServerConfigurationException;
import com.revetsec.oauth.server.OAuthServerSigningException;
import com.revetsec.oauth.server.OAuthServerObserver;

import com.revetsec.oauth.server.OAuthIssuerSigningKey;
import com.revetsec.oauth.server.OAuthIssuerKeySnapshot;
import com.revetsec.oauth.server.OAuthIssuerKeyProvider;
import com.revetsec.oauth.server.OAuthClientMetadataPolicy;
import com.revetsec.oauth.server.InMemoryOAuthClientMetadataCache;
import com.revetsec.oauth.server.OAuthClientMetadataCache;
import com.revetsec.oauth.server.OAuthClientMetadataCacheKey;
import com.revetsec.oauth.server.OAuthClientMetadataCacheEntry;
import com.revetsec.oauth.server.OAuthClientMetadataCacheException;
import com.revetsec.oauth.server.OAuthServerAddressResolver;
import com.revetsec.oauth.server.OAuthClientSecretVerifier;
import com.revetsec.oauth.server.OAuthServerClientRepository;
import com.revetsec.oauth.server.OAuthAuthorizationServerStore;
import com.revetsec.oauth.server.OAuthStoreKey;
import com.revetsec.oauth.server.OAuthStoreEntry;
import com.revetsec.oauth.server.OAuthStoreTransaction;
import com.revetsec.oauth.server.OAuthStoreCommitStatus;
import com.revetsec.oauth.server.OAuthStoreCommitReceipt;
import com.revetsec.oauth.server.OAuthStoreReadResult;
import com.revetsec.oauth.server.OAuthServerClientRegistration;
import com.revetsec.oauth.server.OAuthServerClientAuthentication;
import com.revetsec.oauth.server.OAuthAuthorizationDecision;
import com.revetsec.oauth.server.OAuthGrantPolicy;
import com.revetsec.oauth.server.OAuthGrantContext;
import com.revetsec.oauth.server.OAuthIdentityAssertionAuthorizer;
import com.revetsec.oauth.server.OAuthIdentityAssertionContext;
import com.revetsec.oauth.server.OAuthIdentityAssertionIssuer;
import com.revetsec.oauth.server.OAuthIdentityAssertionIssuerHint;
import com.revetsec.oauth.server.OAuthIdentityAssertionPolicy;
import com.revetsec.oauth.DpopKey;
import com.revetsec.oauth.DpopKeyParseResult;
import com.revetsec.oauth.DpopRequestSigner;
import com.revetsec.oauth.DpopResponseResult;
import com.revetsec.oauth.DpopSignedRequest;
import com.revetsec.oauth.ProtectedResourceDocument;
import com.revetsec.oauth.ProtectedResourceDocumentParseResult;
import com.revetsec.oauth.ResourceChallenge;
import com.revetsec.oauth.ResourceChallengeParseResult;
import com.revetsec.oauth.ResourceDiscoveryOptions;
import com.revetsec.oauth.StepUpRequirements;
import com.revetsec.oauth.server.OAuthIssuerCallerResult;
import com.revetsec.oauth.server.OAuthIssuerDpopPolicy;
import com.revetsec.oidc.BackendIdTokenResult;
import com.revetsec.oidc.BackendIdTokenValidator;
import com.revetsec.oidc.BackendIdentity;
import com.revetsec.oidc.DelegatedRefreshCleanupStore;
import com.revetsec.oidc.DelegatedRefreshCoordinator;
import com.revetsec.oidc.DelegatedRefreshResult;
import com.revetsec.oidc.DelegatedRefreshSeedResult;
import com.revetsec.oidc.DelegatedRefreshStore;
import com.revetsec.oauth.AccessTokenValidator;
import com.revetsec.oauth.JwtAccessTokenValidator;
import com.revetsec.oauth.TokenIntrospectionClient;
import com.revetsec.oauth.VerifiedAccessToken;
import com.revetsec.oauth.AccessTokenCompatibilityMode;
import com.revetsec.oauth.AccessTokenObserver;
import com.revetsec.oauth.AccessTokenValidationResult;
import com.revetsec.oidc.OidcAuthenticationResult;
import com.revetsec.oidc.OidcDeviceAuthentication;
import com.revetsec.oidc.OidcDeviceAuthenticationStartResult;
import com.revetsec.oidc.OidcDevicePollResult;
import com.revetsec.oauth.AuthorizationCompletionResult;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.jose.JwtValidationResult;
import com.revetsec.StateUnsealResult;
import com.revetsec.ErrorCategory;
import com.revetsec.InvalidSealedStateException;
import com.revetsec.OutboundUriPolicy;
import com.revetsec.RevetsecException;
import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.StoreAdmission;
import com.revetsec.StoreCommitTiming;
import com.revetsec.StoreTemporalCondition;
import com.revetsec.StoreTimeObservation;
import com.revetsec.oauth.DeviceAuthorization;
import com.revetsec.oauth.DeviceAuthorizationResult;
import com.revetsec.oauth.AuthorizationStartResult;
import com.revetsec.oauth.DeviceTokenPollResult;
import com.revetsec.oauth.AccessToken;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerError;
import com.revetsec.oauth.BearerChallenge;
import com.revetsec.oauth.ProtectedResourceMetadata;
import com.revetsec.oauth.AccessTokenValidationException;
import com.revetsec.oauth.AuthorizationErrorException;
import com.revetsec.oauth.AuthorizationRedirect;
import com.revetsec.oauth.AuthorizationRequestOptions;
import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oauth.AuthorizationServerMetadata;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.ClientAssertionAudience;
import com.revetsec.oauth.ClientAssertionKeyProvider;
import com.revetsec.oauth.ClientAssertionProvider;
import com.revetsec.oauth.ClientAssertionSigningKey;
import com.revetsec.oauth.OAuthConfigurationException;
import com.revetsec.oauth.ClientCredentialsTokenSource;
import com.revetsec.oauth.ClientSecretBasicEncoding;
import com.revetsec.oauth.DpopAccessTokenResult;
import com.revetsec.oauth.DpopAccessTokenValidator;
import com.revetsec.oauth.DpopChallenge;
import com.revetsec.oauth.DpopError;
import com.revetsec.oauth.DpopReplayCache;
import com.revetsec.oauth.InMemoryDpopReplayCache;
import com.revetsec.oauth.InMemoryPendingAuthorizationStore;
import com.revetsec.oauth.IssuerParameterPolicy;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.OAuthEndpoint;
import com.revetsec.oauth.OAuthErrorResponseException;
import com.revetsec.oauth.OAuthException;
import com.revetsec.oauth.OAuthObserver;
import com.revetsec.oauth.OAuthResponseException;
import com.revetsec.oauth.OAuthTokenExchangeResult;
import com.revetsec.oauth.OAuthTransportException;
import com.revetsec.oauth.OAuthValidationException;
import com.revetsec.oauth.PendingAuthorization;
import com.revetsec.oauth.PendingAuthorizationSource;
import com.revetsec.oauth.PendingAuthorizationStore;
import com.revetsec.oauth.PendingAuthorizationStoreException;
import com.revetsec.oauth.RefreshToken;
import com.revetsec.oauth.SecurityToken;
import com.revetsec.oauth.SecurityTokenType;
import com.revetsec.oauth.TokenExchangeRequest;
import com.revetsec.oauth.TokenRequestOptions;
import com.revetsec.oauth.TokenResponse;
import com.revetsec.oauth.TokenTypeHint;
import com.revetsec.oidc.IdToken;
import com.revetsec.oidc.OidcAuthentication;
import com.revetsec.oidc.OidcAuthenticationOptions;
import com.revetsec.oidc.OidcClient;
import com.revetsec.oidc.OidcCompatibilityMode;
import com.revetsec.oidc.OidcException;
import com.revetsec.oidc.OidcObserver;
import com.revetsec.oidc.OidcIssuerPolicy;
import com.revetsec.oidc.OidcLogoutException;
import com.revetsec.oidc.OidcLogoutHint;
import com.revetsec.oidc.OidcLogoutHintParseResult;
import com.revetsec.oidc.OidcLogoutRequest;
import com.revetsec.oidc.OidcLogoutResult;
import com.revetsec.oidc.OidcBackChannelLogoutResult;
import com.revetsec.oidc.OidcProviderMetadata;
import com.revetsec.oidc.OidcSessionReference;
import com.revetsec.oidc.OidcUserInfo;
import com.revetsec.oidc.OidcValidationException;
import com.revetsec.oidc.OidcRefresh;
import com.revetsec.oidc.PendingOidcLogout;
import com.revetsec.oidc.PendingOidcLogoutSource;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonNull;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import com.revetsec.jose.JoseException;
import com.revetsec.jose.JoseObserver;
import com.revetsec.jose.Jwk;
import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksUnavailableException;
import com.revetsec.jose.JwkSkipReason;
import com.revetsec.jose.JwksSource;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.jose.JwsSigningException;
import com.revetsec.jose.Jwt;
import com.revetsec.jose.JwtClaims;
import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.jose.JwtSigningHeader;
import com.revetsec.jose.JwtType;
import com.revetsec.jose.JwtValidationException;
import com.revetsec.jose.JwtValidator;
import com.revetsec.jose.MalformedJoseInputException;
import com.revetsec.jose.RemoteJwksSource;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.jose.UnsupportedJoseFeatureException;
import com.revetsec.saml.InMemoryPendingSamlAuthenticationStore;
import com.revetsec.saml.InMemorySamlReplayCache;
import com.revetsec.saml.PendingSamlAuthentication;
import com.revetsec.saml.PendingSamlAuthenticationSource;
import com.revetsec.saml.PendingSamlAuthenticationStore;
import com.revetsec.saml.PendingSamlLogout;
import com.revetsec.saml.PendingSamlLogoutSource;
import com.revetsec.saml.SamlAttribute;
import com.revetsec.saml.SamlAttributeValue;
import com.revetsec.saml.SamlAuthentication;
import com.revetsec.saml.SamlAuthenticationRequestOptions;
import com.revetsec.saml.SamlAuthenticationRequestResult;
import com.revetsec.saml.SamlAuthenticationResult;
import com.revetsec.saml.SamlCompatibilityMode;
import com.revetsec.saml.SamlCredential;
import com.revetsec.saml.SamlIdentityProvider;
import com.revetsec.saml.SamlIdentityProviderMetadata;
import com.revetsec.saml.SamlIdentityProviderMetadataResult;
import com.revetsec.saml.SamlIdentityProviderRollover;
import com.revetsec.saml.SamlRolloverPolicy;
import com.revetsec.saml.SamlLogoutRedirectResult;
import com.revetsec.saml.SamlLogoutPostResult;
import com.revetsec.saml.SamlLogoutRequest;
import com.revetsec.saml.SamlLogoutRequestResult;
import com.revetsec.saml.SamlLogoutResponseRedirectResult;
import com.revetsec.saml.SamlLogoutResponsePostResult;
import com.revetsec.saml.SamlLogoutResult;
import com.revetsec.saml.SamlLogoutStatus;
import com.revetsec.saml.SamlNameId;
import com.revetsec.saml.SamlPendingConsumeResult;
import com.revetsec.saml.SamlPendingSaveResult;
import com.revetsec.saml.SamlPostBindingMessage;
import com.revetsec.saml.SamlPostBindingParseResult;
import com.revetsec.saml.SamlPostForm;
import com.revetsec.saml.SamlRedirectBindingMessage;
import com.revetsec.saml.SamlRedirectBindingParseResult;
import com.revetsec.saml.SamlReplayCache;
import com.revetsec.saml.SamlServiceProvider;
import com.revetsec.saml.SamlObserver;
import com.revetsec.saml.SamlServiceProviderMetadata;
import com.revetsec.saml.SamlServiceProviderMetadataResult;
import com.revetsec.saml.SamlSessionReference;
import com.revetsec.saml.SamlSubjectKey;
import com.revetsec.webauthn.InMemoryWebAuthnStore;
import com.revetsec.webauthn.WebAuthnAccountDisableResult;
import com.revetsec.webauthn.WebAuthnAuthentication;
import com.revetsec.webauthn.WebAuthnAuthenticationRequestResult;
import com.revetsec.webauthn.WebAuthnAuthenticationResult;
import com.revetsec.webauthn.WebAuthnBrowserRequest;
import com.revetsec.webauthn.WebAuthnCredentialImport;
import com.revetsec.webauthn.WebAuthnCredentialImportResult;
import com.revetsec.webauthn.WebAuthnCredentialListResult;
import com.revetsec.webauthn.WebAuthnCredentialRemovalResult;
import com.revetsec.webauthn.WebAuthnRecoveryGate;
import com.revetsec.webauthn.WebAuthnReauthentication;
import com.revetsec.webauthn.WebAuthnReauthenticationResult;
import com.revetsec.webauthn.WebAuthnRegistration;
import com.revetsec.webauthn.WebAuthnRegistrationMode;
import com.revetsec.webauthn.WebAuthnRegistrationOptions;
import com.revetsec.webauthn.WebAuthnRegistrationRequestResult;
import com.revetsec.webauthn.WebAuthnRegistrationResult;
import com.revetsec.webauthn.WebAuthnRejectionReason;
import com.revetsec.webauthn.WebAuthnRelyingParty;
import com.revetsec.webauthn.WebAuthnSecondFactor;
import com.revetsec.webauthn.WebAuthnSecondFactorResult;
import com.revetsec.webauthn.WebAuthnSettings;
import com.revetsec.webauthn.WebAuthnStore;
import com.revetsec.webauthn.WebAuthnStoreCommitResult;
import com.revetsec.webauthn.WebAuthnStoreCommitReceipt;
import com.revetsec.webauthn.WebAuthnStoreEntry;
import com.revetsec.webauthn.WebAuthnStoreKey;
import com.revetsec.webauthn.WebAuthnStoreReadResult;
import com.revetsec.webauthn.WebAuthnStoreSnapshot;
import com.revetsec.webauthn.WebAuthnStoreWrite;
import com.revetsec.webauthn.WebAuthnUserVerificationResult;
import com.revetsec.scim.ScimAttributeDefinition;
import com.revetsec.scim.ScimAttributePath;
import com.revetsec.scim.ScimAttributePathParseResult;
import com.revetsec.scim.ScimAttributeSelection;
import com.revetsec.scim.ScimAttributeSelectionResult;
import com.revetsec.scim.ScimAttributeType;
import com.revetsec.scim.ScimAuthenticationScheme;
import com.revetsec.scim.ScimComparisonOperator;
import com.revetsec.scim.ScimCompatibility;
import com.revetsec.scim.ScimCompatibilityFeature;
import com.revetsec.scim.ScimContentTypeResult;
import com.revetsec.scim.ScimEnterpriseUser;
import com.revetsec.scim.ScimError;
import com.revetsec.scim.ScimErrorType;
import com.revetsec.scim.ScimFilter;
import com.revetsec.scim.ScimFilterEvaluationResult;
import com.revetsec.scim.ScimFilterEvaluator;
import com.revetsec.scim.ScimFilterLimits;
import com.revetsec.scim.ScimFilterParseResult;
import com.revetsec.scim.ScimFilterPolicy;
import com.revetsec.scim.ScimFilterValue;
import com.revetsec.scim.ScimFilterVisitor;
import com.revetsec.scim.ScimGroup;
import com.revetsec.scim.ScimIfMatchResult;
import com.revetsec.scim.ScimIfNoneMatchResult;
import com.revetsec.scim.ScimLimits;
import com.revetsec.scim.ScimListPage;
import com.revetsec.scim.ScimLogicalOperator;
import com.revetsec.scim.ScimMembershipPatch;
import com.revetsec.scim.ScimMembershipPatchResult;
import com.revetsec.scim.ScimMutability;
import com.revetsec.scim.ScimObserver;
import com.revetsec.scim.ScimPaginationConfig;
import com.revetsec.scim.ScimPaginationMethod;
import com.revetsec.scim.ScimPatchApplicationResult;
import com.revetsec.scim.ScimPatchOperation;
import com.revetsec.scim.ScimPatchOperationType;
import com.revetsec.scim.ScimPatchParseResult;
import com.revetsec.scim.ScimPatchRequest;
import com.revetsec.scim.ScimPatchResult;
import com.revetsec.scim.ScimQuery;
import com.revetsec.scim.ScimQueryParseResult;
import com.revetsec.scim.ScimResource;
import com.revetsec.scim.ScimResourceParseResult;
import com.revetsec.scim.ScimResourceType;
import com.revetsec.scim.ScimResponse;
import com.revetsec.scim.ScimResponseResult;
import com.revetsec.scim.ScimReturned;
import com.revetsec.scim.ScimSchema;
import com.revetsec.scim.ScimSchemaExtension;
import com.revetsec.scim.ScimServiceProvider;
import com.revetsec.scim.ScimServiceProviderConfig;
import com.revetsec.scim.ScimSortOrder;
import com.revetsec.scim.ScimStringMatchResult;
import com.revetsec.scim.ScimStringMatching;
import com.revetsec.scim.ScimUniqueness;
import com.revetsec.scim.ScimUser;

// Type inventory for exerciseAdditionalExportedTypes.
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.JwksPublisher;
import com.revetsec.jose.JwksResponse;
import com.revetsec.jose.PublishedJwk;
import com.revetsec.oauth.AccessTokenAcquisitionResult;
import com.revetsec.oauth.AuthorizationResponseParseResult;
import com.revetsec.oauth.AuthorizationServerMetadataParseResult;
import com.revetsec.oauth.OAuthEndpointError;
import com.revetsec.oauth.OAuthTokenRequestResult;
import com.revetsec.oauth.PendingAuthorizationSaveResult;
import com.revetsec.oidc.OidcProviderMetadataParseResult;
import com.revetsec.oidc.OidcRefreshResult;
import com.revetsec.oidc.OidcSessionReferenceParseResult;
import com.revetsec.oidc.OidcUserInfoResult;
import com.revetsec.password.Argon2idParameters;
import com.revetsec.password.LegacyPasswordPreparation;
import com.revetsec.password.PasswordHash;
import com.revetsec.password.PasswordHashResult;
import com.revetsec.password.PasswordHasher;
import com.revetsec.password.PasswordPepperKey;
import com.revetsec.password.PasswordPepperSnapshot;
import com.revetsec.password.PasswordPepperSnapshotResult;
import com.revetsec.password.PasswordPepperSource;
import com.revetsec.password.PasswordRejectionReason;
import com.revetsec.password.PasswordUnavailableReason;
import com.revetsec.password.PasswordVerificationLimits;
import com.revetsec.password.PasswordVerificationResult;
import com.revetsec.password.PasswordWorkGate;
import com.revetsec.password.Pbkdf2Hmac;
import com.revetsec.saml.SamlSessionReferenceParseResult;
import com.revetsec.saml.SamlSessionReferenceSealResult;
import com.revetsec.scim.ScimResourceWorkLimitException;
import com.revetsec.totp.InMemoryTotpStore;
import com.revetsec.totp.RecoveryCodeRotationResult;
import com.revetsec.totp.RecoveryCodeUse;
import com.revetsec.totp.RecoveryCodeUseResult;
import com.revetsec.totp.RecoveryCodes;
import com.revetsec.totp.TotpAuthenticationMethod;
import com.revetsec.totp.TotpAuthenticator;
import com.revetsec.totp.TotpEnrollment;
import com.revetsec.totp.TotpEnrollmentCancellationResult;
import com.revetsec.totp.TotpEnrollmentOptions;
import com.revetsec.totp.TotpEnrollmentRequestResult;
import com.revetsec.totp.TotpEnrollmentResult;
import com.revetsec.totp.TotpFactor;
import com.revetsec.totp.TotpFactorImport;
import com.revetsec.totp.TotpFactorImportResult;
import com.revetsec.totp.TotpFactorRemovalResult;
import com.revetsec.totp.TotpNamespaceInitializationResult;
import com.revetsec.totp.TotpPendingEnrollment;
import com.revetsec.totp.TotpRecoveryContext;
import com.revetsec.totp.TotpRecoveryGate;
import com.revetsec.totp.TotpRejectionReason;
import com.revetsec.totp.TotpStatus;
import com.revetsec.totp.TotpStatusResult;
import com.revetsec.totp.TotpStore;
import com.revetsec.totp.TotpStoreCommitResult;
import com.revetsec.totp.TotpStoreCommitReceipt;
import com.revetsec.totp.TotpStoreEntry;
import com.revetsec.totp.TotpStoreKey;
import com.revetsec.totp.TotpStoreReadResult;
import com.revetsec.totp.TotpStoreRecord;
import com.revetsec.totp.TotpStoreResealResult;
import com.revetsec.totp.TotpStoreSnapshot;
import com.revetsec.totp.TotpStoreWrite;
import com.revetsec.totp.TotpUnavailableReason;
import com.revetsec.totp.TotpVerification;
import com.revetsec.totp.TotpVerificationResult;

import java.lang.module.ModuleDescriptor;
import java.lang.module.ModuleFinder;
import java.lang.module.ModuleReference;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.JarURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

/**
 * A minimal application that consumes the packaged Revetsec JAR. The Maven consumer ({@code pom.xml}) and the Gradle
 * consumer ({@code build.gradle}) both compile and run it.
 * <p>
 * It checks what any consumer can observe: the root package is on the class path and comes from a JAR, that JAR
 * declares {@code Automatic-Module-Name: com.revetsec}, and the module system resolves it under that name.
 * <p>
 * It also checks the public API of every exported package and uses every public type, nested builders and enums
 * included. The JOSE calls validate a JWT the consumer signs itself with a fresh RSA key, against a key set it
 * writes, refuse forged, unsigned, malformed and unsupported tokens, and build a remote key source without any I/O.
 * The checked-in source has explicit JSpecify signatures. The verifier removes only those type annotations and
 * imports from its temporary consumer copy, preserving executable Java and literals. Both consumers compile that
 * copy with every lint warning an error and with nothing but the Revetsec JAR on the class path,
 * so a build proves that the published signatures resolve without Revetsec's provided-scope annotation JARs
 * (JSpecify, the jsr305 concurrency markers and Error Prone's annotations), and a run proves the calls work without
 * them. It prints {@code public-api=...} only after every call behaved as documented;
 * {@code verify-packaged-consumer.py} requires that line from both consumers.
 * <p>
 * The first argument, if present, is the path of the JAR the caller expects the root package to come from.
 */
public final class PackagedConsumer {
	private static final String MODULE_NAME = "com.revetsec";
	private static final String ROOT_PACKAGE_INFO_CLASS = "com.revetsec.package-info";
	private static final String ROOT_PACKAGE_INFO_RESOURCE = "com/revetsec/package-info.class";
	private static final String SEALING_CONTEXT = "packaged-consumer";
	private static final String ISSUER = "https://login.example.com/tenant-1";
	private static final String AUDIENCE = "packaged-consumer";
	private static final String KEY_ID = "consumer-key-1";
	private static final BrowserBinding BROWSER_BINDING = BrowserBinding.fromTrustedPersistence("consumer-browser");
	// A fixed clock, so the tokens' lifetimes do not depend on when the consumer runs.
	private static final Instant NOW = Instant.ofEpochSecond(1_800_000_000L);
	private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

	private PackagedConsumer() {
		// Entry point only.
	}

	public static void main(@NonNull String @NonNull [] arguments) throws Exception {
  BrowserRequestOriginPolicy.Builder browserOriginBuilder = BrowserRequestOriginPolicy
    .withAllowedOrigins(Set.of(URI.create("https://consumer.example.com")));
  BrowserRequestOriginPolicy browserOriginPolicy = browserOriginBuilder.allowMissingMetadata(false).build();
  BrowserRequestOriginResult browserOriginAllowed = browserOriginPolicy.checkResult("POST",
    List.of("same-origin"), List.of("null"));
  BrowserRequestOriginResult browserOriginRejected = browserOriginPolicy.checkResult("POST",
    List.of("cross-site"), List.of());
  require(browserOriginAllowed instanceof BrowserRequestOriginResult.Allowed allowed
    && allowed.getBasis() == BrowserRequestOriginResult.Basis.SAME_ORIGIN
    && browserOriginRejected instanceof BrowserRequestOriginResult.Rejected rejected
    && rejected.getReason() == BrowserRequestOriginResult.Reason.CROSS_SITE,
    "browser request-origin result contract");
  require(WebAuthnRegistration.class.getDeclaredMethod("getAaguid").getReturnType() == Optional.class
    && WebAuthnRegistration.class.getDeclaredMethod("isBackupEligible").getReturnType() == Boolean.class
    && WebAuthnRegistration.class.getDeclaredMethod("isBackedUp").getReturnType() == Boolean.class
    && WebAuthnRegistration.class.getDeclaredMethod("isUserVerifiedAtRegistration").getReturnType() == Boolean.class
    && WebAuthnAuthentication.class.getDeclaredMethod("isBackupEligible").getReturnType() == Boolean.class
    && WebAuthnAuthentication.class.getDeclaredMethod("isBackedUp").getReturnType() == Boolean.class
    && WebAuthnReauthentication.class.getDeclaredMethod("isBackupEligible").getReturnType() == Boolean.class
    && WebAuthnReauthentication.class.getDeclaredMethod("isBackedUp").getReturnType() == Boolean.class,
    "WebAuthn metadata annotation-free signatures");
  require(OAuthServerResponse.class.getConstructors().length == 0, "server response restricted construction");
  require(OAuthServerResponse.class.getDeclaredMethod("getStatusCode").getReturnType() == Integer.class
    && OAuthServerResponse.class.getDeclaredMethod("getHeaders").getReturnType() == Map.class
    && OAuthServerResponse.class.getDeclaredMethod("getLocationWithCredentials").getReturnType() == Optional.class
    && OAuthServerResponse.class.getDeclaredMethod("toHttpBodyWithCredentials").getReturnType() == byte[].class,
    "server response annotation-free exported method signatures");
  OAuthServerAddressResolver metadataResolver = (hostname, remainingBudget) -> List.of();
  OAuthClientMetadataPolicy.Builder metadataBuilder = OAuthClientMetadataPolicy.withAddressResolver(metadataResolver).cache(InMemoryOAuthClientMetadataCache.fromMaximumEntries(128));
  OAuthClientMetadataPolicy metadataPolicy = metadataBuilder.allowedOrigins(Set.of(URI.create("https://consumer.example.com")))
   .allowedOrigins(null).maximumDocumentBytes(1024).maximumDocumentBytes(null)
   .maximumFreshness(Duration.ZERO).maximumFreshness(null).maximumConcurrentFetches(1).maximumConcurrentFetches(null)
   .maximumResolvedAddresses(1).maximumResolvedAddresses(null).addressResolver(metadataResolver).build();
  if (!metadataPolicy.getEnabled() || metadataPolicy.getAllowedOrigins().isPresent()
   || metadataPolicy.getAddressResolver().orElseThrow() != metadataResolver || metadataPolicy.getMaximumDocumentBytes() != 5120
   || !metadataPolicy.getMaximumFreshness().equals(Duration.ofSeconds(300))
   || metadataPolicy.getMaximumConcurrentFetches() != 8 || metadataPolicy.getMaximumResolvedAddresses() != 16
   || OAuthClientMetadataPolicy.disabledInstance().getEnabled() || !OAuthClientMetadataPolicy.fromAddressResolverAndCache(metadataResolver, InMemoryOAuthClientMetadataCache.fromMaximumEntries(128)).getEnabled())
   throw new AssertionError("CIMD policy contract");

  InMemoryOAuthClientMetadataCache localCache = InMemoryOAuthClientMetadataCache.fromMaximumEntries(2);
  OAuthClientMetadataCache cache = localCache;
  String cacheDigest = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]);
  OAuthClientMetadataCacheKey cacheKey = OAuthClientMetadataCacheKey.fromStoredForm("revetsec:cimd-cache:1:" + cacheDigest + ":" + cacheDigest);
  OAuthClientMetadataCacheEntry cacheEntry = OAuthClientMetadataCacheEntry.fromStoredForm(cacheKey, cacheDigest, NOW, "storage-only-test-carrier");
  require(localCache.getMaximumEntries() == 2 && InMemoryOAuthClientMetadataCache.fromDefaults().getMaximumEntries() == 128,
    "cache defaults and explicit local capacity");
  require(cache.read(cacheKey, Duration.ofSeconds(1)).isEmpty()
    && cache.compareAndSet(cacheKey, null, cacheEntry, Duration.ofSeconds(1))
    && cache.read(cacheKey, Duration.ofSeconds(1)).orElseThrow().getVersion().equals(cacheDigest)
    && cacheEntry.getKey().equals(cacheKey) && cacheEntry.getExpiresAt().equals(NOW)
    && cacheEntry.toSealedForm().equals("storage-only-test-carrier"), "opaque cache storage round trip");
  OAuthClientMetadataPolicy selectedCachePolicy = metadataBuilder.cache(cache).build();
  require(selectedCachePolicy.getCache().orElseThrow() == cache, "explicit cache selection");
  metadataBuilder.cache(null);
  try {
   metadataBuilder.build();
   throw new AssertionError("Cleared cache selected implicit storage");
  } catch (IllegalStateException expected) {
   require(selectedCachePolicy.getCache().orElseThrow() == cache,
     "clearing the builder preserves its existing policy snapshot");
  }
  require(cache.compareAndSet(cacheKey, cacheDigest, null, Duration.ofSeconds(1))
    && cache.read(cacheKey, Duration.ofSeconds(1)).isEmpty(), "exact-version cache deletion");
  OAuthClientMetadataCacheException cacheFailure = OAuthClientMetadataCacheException.fromReason(OAuthClientMetadataCacheException.Reason.UNAVAILABLE);
  require(cacheFailure.getReason() == OAuthClientMetadataCacheException.Reason.UNAVAILABLE
    && cacheFailure.getCategory() == ErrorCategory.TRANSPORT && cacheFailure.isTemporaryCondition()
    && cacheFailure.getCause() == null, "fixed cache provider failure");


  for(Class<?> issuerContract:List.of(OAuthServerInteraction.class,OAuthAuthorizationResult.class,OAuthTokenResult.class,
    OAuthRevocationResult.class,OAuthIntrospectionResult.class,OAuthIssuerAccessTokenResult.class,OAuthServerException.class,
    OAuthIssuerClientAccessTokenResult.class,OAuthIssuerClientAccessTokenResult.Succeeded.class,OAuthIssuerClientAccessTokenResult.Rejected.class,
    OAuthServerValidationException.class,OAuthServerStoreException.class,OAuthServerTransportException.class,
    OAuthServerConfigurationException.class,OAuthServerSigningException.class)) {
   for(var constructor:issuerContract.getDeclaredConstructors()) require(!java.lang.reflect.Modifier.isPublic(constructor.getModifiers())
     && !java.lang.reflect.Modifier.isProtected(constructor.getModifiers()),"restricted issuer construction");
   for(var method:issuerContract.getDeclaredMethods()) require(!(java.lang.reflect.Modifier.isPublic(method.getModifiers())
     && java.lang.reflect.Modifier.isStatic(method.getModifiers())),"restricted issuer factories");
  }
  OAuthServerObserver issuerObserver=OAuthServerObserver.disabledInstance();
  require(issuerObserver==OAuthServerObserver.disabledInstance(),"shared disabled issuer observer");
  issuerObserver.willHandleEndpoint(OAuthServerObserver.Endpoint.TOKEN);
  issuerObserver.didHandleEndpoint(OAuthServerObserver.Endpoint.TOKEN,200,Duration.ZERO);
  require(JwksUnavailableException.Reason.valueOf("NO_USABLE_KEY") == JwksUnavailableException.Reason.NO_USABLE_KEY, "key set failure reasons");
  issuerObserver.didRejectEndpoint(OAuthServerObserver.Endpoint.TOKEN,OAuthServerException.Reason.INVALID_GRANT,400,Duration.ZERO);
  issuerObserver.didRejectAssertion(OAuthServerObserver.AssertionKind.IDENTITY_ASSERTION,OAuthServerObserver.AssertionRejectionReason.REPLAYED);
  require(OAuthIssuerAccessTokenResult.class.isSealed() && OAuthServerException.class.isSealed(),"sealed issuer contracts");


		ClassLoader classLoader = PackagedConsumer.class.getClassLoader();
		URL resource = classLoader.getResource(ROOT_PACKAGE_INFO_RESOURCE);

		if (resource == null)
			throw new IllegalStateException(ROOT_PACKAGE_INFO_RESOURCE + " is not on the class path");

		URLConnection connection = resource.openConnection();

		if (!(connection instanceof JarURLConnection))
			throw new IllegalStateException(ROOT_PACKAGE_INFO_RESOURCE + " must come from a JAR, found " + resource);

		connection.setUseCaches(false);
		Path jar = Path.of(((JarURLConnection) connection).getJarFileURL().toURI()).toRealPath();

		if (arguments.length > 0) {
			Path expectedJar = Path.of(arguments[0]).toRealPath();

			if (!expectedJar.equals(jar))
				throw new IllegalStateException("Root package came from " + jar + ", expected " + expectedJar);
		}

		String automaticModuleName;

		try (JarFile jarFile = new JarFile(jar.toFile())) {
			Manifest manifest = jarFile.getManifest();
			automaticModuleName = manifest == null ? null : manifest.getMainAttributes().getValue("Automatic-Module-Name");
		}

		if (!MODULE_NAME.equals(automaticModuleName))
			throw new IllegalStateException("Automatic-Module-Name is " + automaticModuleName + ", expected " + MODULE_NAME);

		ModuleReference moduleReference = ModuleFinder.of(jar).find(MODULE_NAME)
				.orElseThrow(() -> new IllegalStateException("The module system does not resolve " + MODULE_NAME + " from " + jar));
		ModuleDescriptor descriptor = moduleReference.descriptor();

		if (!descriptor.isAutomatic())
			throw new IllegalStateException(MODULE_NAME + " must be an automatic module; the plan uses Automatic-Module-Name");

		// Load, without initializing, the root package-info class to prove this runtime accepts the class file.
		Class<?> packageInfo = Class.forName(ROOT_PACKAGE_INFO_CLASS, false, classLoader);

		List<String> calledApi = new ArrayList<>();
		String json = exerciseJsonModel(calledApi);
		exerciseResultTypes();
		exerciseAdditionalExportedTypes();
		exerciseConfigurationDiagnostics();
		exerciseStateSealer(json, calledApi);
		exerciseOutboundUriPolicy(calledApi);
		exerciseJose(calledApi);
		exerciseOAuth(calledApi);
		exerciseOidc(calledApi);
		exerciseIssuerApplicationContracts();
		exerciseIssuerStorageCarriers();
		exerciseIssuerKeys();
		calledApi.add("com.revetsec.oauth.server");
		exerciseExportedTypes("com.revetsec.saml", new Class<?>[] {
				InMemoryPendingSamlAuthenticationStore.class, InMemorySamlReplayCache.class, PendingSamlAuthentication.class, PendingSamlAuthenticationSource.class,
				PendingSamlAuthenticationStore.class, PendingSamlLogout.class, PendingSamlLogoutSource.class, SamlAttribute.class,
				SamlAttributeValue.class, SamlAuthentication.class, SamlAuthenticationRequestOptions.class, SamlAuthenticationRequestResult.class,
				SamlAuthenticationResult.class, SamlCompatibilityMode.class, SamlCredential.class, SamlIdentityProvider.class,
				SamlIdentityProviderRollover.class, SamlIdentityProviderRollover.Update.class, SamlRolloverPolicy.class, SamlRolloverPolicy.Builder.class,
				SamlIdentityProviderMetadata.class, SamlIdentityProviderMetadataResult.class, SamlLogoutRedirectResult.class, SamlLogoutPostResult.class, SamlLogoutRequest.class,
				SamlLogoutRequestResult.class, SamlLogoutResponseRedirectResult.class, SamlLogoutResponsePostResult.class, SamlLogoutResult.class, SamlLogoutStatus.class,
				SamlNameId.class, SamlPendingConsumeResult.class, SamlPendingSaveResult.class, SamlPostBindingMessage.class,
				SamlPostBindingParseResult.class, SamlPostForm.class, SamlRedirectBindingMessage.class, SamlRedirectBindingParseResult.class,
				SamlReplayCache.class, SamlObserver.class, SamlServiceProvider.class, SamlServiceProviderMetadata.class, SamlServiceProviderMetadataResult.class,
				SamlSessionReference.class, SamlSubjectKey.class
		});
		calledApi.add("com.revetsec.saml");
		exerciseExportedTypes("com.revetsec.webauthn", new Class<?>[] {
				InMemoryWebAuthnStore.class, WebAuthnAccountDisableResult.class, WebAuthnAuthentication.class, WebAuthnAuthenticationRequestResult.class,
				WebAuthnAuthenticationResult.class, WebAuthnBrowserRequest.class, WebAuthnCredentialListResult.class, WebAuthnCredentialRemovalResult.class,
				WebAuthnRecoveryGate.class, WebAuthnRegistration.class, WebAuthnRegistrationOptions.class, WebAuthnRegistrationRequestResult.class,
				WebAuthnRegistrationResult.class, WebAuthnRejectionReason.class, WebAuthnRelyingParty.class, WebAuthnSettings.class,
				WebAuthnStore.class, WebAuthnStoreCommitResult.class, WebAuthnStoreCommitReceipt.class,
                WebAuthnStoreReadResult.Fenced.class,
                WebAuthnRegistrationRequestResult.ReconciliationRequired.class, WebAuthnAuthenticationRequestResult.ReconciliationRequired.class,
                WebAuthnRegistrationResult.ReconciliationRequired.class, WebAuthnAuthenticationResult.ReconciliationRequired.class,
                WebAuthnCredentialRemovalResult.ReconciliationRequired.class, WebAuthnAccountDisableResult.ReconciliationRequired.class,
                WebAuthnStoreEntry.class, WebAuthnStoreKey.class,
				WebAuthnStoreReadResult.class, WebAuthnStoreSnapshot.class, WebAuthnStoreWrite.class
		});
		calledApi.add("com.revetsec.webauthn");
		exerciseExportedTypes("com.revetsec.scim", new Class<?>[] {
				ScimAttributeDefinition.class, ScimAttributePath.class, ScimAttributePathParseResult.class, ScimAttributeSelection.class,
				ScimAttributeSelectionResult.class, ScimAttributeType.class, ScimAuthenticationScheme.class, ScimComparisonOperator.class,
				ScimCompatibility.class, ScimCompatibilityFeature.class, ScimContentTypeResult.class, ScimError.class,
				ScimErrorType.class, ScimFilter.class, ScimFilterEvaluationResult.class, ScimFilterEvaluator.class,
				ScimFilterLimits.class, ScimFilterParseResult.class,
				ScimFilterPolicy.class, ScimFilterValue.class, ScimFilterVisitor.class, ScimIfMatchResult.class,
				ScimIfNoneMatchResult.class, ScimLimits.class, ScimListPage.class, ScimLogicalOperator.class,
				ScimMembershipPatch.class, ScimMembershipPatchResult.class, ScimMutability.class, ScimObserver.class,
				ScimPaginationConfig.class, ScimPaginationMethod.class, ScimPatchApplicationResult.class, ScimPatchOperation.class,
				ScimPatchOperationType.class, ScimPatchParseResult.class, ScimPatchRequest.class, ScimPatchResult.class,
				ScimQuery.class, ScimQueryParseResult.class, ScimResource.class, ScimResourceParseResult.class,
				ScimResourceType.class, ScimResponse.class, ScimResponseResult.class, ScimReturned.class,
				ScimSchema.class, ScimSchemaExtension.class, ScimServiceProvider.class, ScimServiceProviderConfig.class,
				ScimSortOrder.class, ScimStringMatchResult.class, ScimStringMatching.class, ScimUniqueness.class
		});
		calledApi.add("com.revetsec.scim");

		exerciseSharedClockContracts();
		calledApi.add("shared-clock");

		System.out.println("jar=" + jar);
		System.out.println("automatic-module-name=" + automaticModuleName);
		System.out.println("root-package-info=" + packageInfo.getName());
		System.out.println("packages=" + String.join(",", new TreeSet<>(descriptor.packages())));
		System.out.println("runtime=" + Runtime.version());
		System.out.println("error-categories=" + Arrays.toString(ErrorCategory.values()));
		System.out.println("public-api=" + String.join(",", calledApi));
	}

	/** Exercises the three configuration-only inspection surfaces without constructing their services. */
	private static void exerciseConfigurationDiagnostics() {
		var totpBuilder = TotpAuthenticator.withIssuer("consumer-totp");
		var webAuthnBuilder = WebAuthnRelyingParty.withRelyingPartyId("login.example.com");
		var issuerBuilder = OAuthAuthorizationServer.withIssuer(ISSUER);
		List<ConfigurationDiagnostic> totp = totpBuilder.configurationDiagnostics();
		List<ConfigurationDiagnostic> webAuthn = webAuthnBuilder.configurationDiagnostics();
		List<ConfigurationDiagnostic> issuer = issuerBuilder.configurationDiagnostics();
		require(totp.equals(List.of(
				ConfigurationDiagnostic.TOTP_CREDENTIAL_NAMESPACE_REQUIRED,
				ConfigurationDiagnostic.TOTP_RECOVERY_EPOCH_REQUIRED,
				ConfigurationDiagnostic.TOTP_STORE_REQUIRED,
				ConfigurationDiagnostic.TOTP_STATE_SEALER_REQUIRED,
				ConfigurationDiagnostic.TOTP_RECOVERY_GATE_REQUIRED))
				&& webAuthn.equals(List.of(
						ConfigurationDiagnostic.WEBAUTHN_RELYING_PARTY_NAME_REQUIRED,
						ConfigurationDiagnostic.WEBAUTHN_CREDENTIAL_NAMESPACE_REQUIRED,
						ConfigurationDiagnostic.WEBAUTHN_ALLOWED_ORIGINS_REQUIRED,
						ConfigurationDiagnostic.WEBAUTHN_STORE_REQUIRED,
						ConfigurationDiagnostic.WEBAUTHN_STATE_SEALER_REQUIRED,
						ConfigurationDiagnostic.WEBAUTHN_RECOVERY_GATE_REQUIRED))
				&& issuer.equals(List.of(
						ConfigurationDiagnostic.OAUTH_AUTHORIZATION_ENDPOINT_REQUIRED,
						ConfigurationDiagnostic.OAUTH_TOKEN_ENDPOINT_REQUIRED,
						ConfigurationDiagnostic.OAUTH_JWKS_ENDPOINT_REQUIRED,
						ConfigurationDiagnostic.OAUTH_CLIENT_REPOSITORY_REQUIRED,
						ConfigurationDiagnostic.OAUTH_STORE_REQUIRED,
						ConfigurationDiagnostic.OAUTH_SIGNING_KEYS_REQUIRED,
						ConfigurationDiagnostic.OAUTH_STATE_SEALER_REQUIRED,
						ConfigurationDiagnostic.OAUTH_GRANT_POLICY_REQUIRED,
						ConfigurationDiagnostic.OAUTH_RESOURCES_REQUIRED)),
				"configuration diagnostics retain deterministic missing-setting order");
		require(totpBuilder == totpBuilder.credentialNamespace("consumer-namespace")
				&& webAuthnBuilder == webAuthnBuilder.relyingPartyName("Consumer RP")
				&& issuerBuilder == issuerBuilder.authorizationEndpoint(URI.create(ISSUER + "/authorize")),
				"configuration setters retain builder identity");
		require(totp.size() == 5 && webAuthn.size() == 6 && issuer.size() == 9
				&& totpBuilder.configurationDiagnostics().size() == 4
				&& webAuthnBuilder.configurationDiagnostics().size() == 5
				&& issuerBuilder.configurationDiagnostics().size() == 8,
				"configuration diagnostics are immutable point-in-time snapshots");
		for (ConfigurationDiagnostic diagnostic : ConfigurationDiagnostic.values()) {
			require(!diagnostic.getFieldCode().isEmpty() && !diagnostic.getReasonCode().isEmpty()
					&& !diagnostic.getMessage().isEmpty() && !diagnostic.getDocumentationReference().isEmpty(),
					"configuration diagnostics expose fixed metadata");
		}
		for (List<ConfigurationDiagnostic> snapshot : List.of(totp, webAuthn, issuer)) {
			try {
				snapshot.clear();
				throw new AssertionError("Configuration diagnostics were mutable");
			} catch (UnsupportedOperationException expected) {
				// Immutable consumer snapshot.
			}
		}
	}


    /** Exercises joined carrier linkage and restricted result shape; carrier facts grant no service readiness. */
    private static void exerciseSharedClockContracts() throws ReflectiveOperationException {
        Class<?>[] storeTypes={
            StoreAdmission.class,StoreCommitTiming.class,StoreTemporalCondition.class,
            StoreTimeObservation.class,StoreTimeObservation.Healthy.class,StoreTimeObservation.Unavailable.class,
            com.revetsec.oauth.server.OAuthStoreCommitReceipt.class,com.revetsec.oauth.server.OAuthStoreReadResult.class,
            com.revetsec.oauth.server.OAuthStoreReadResult.Available.class,com.revetsec.oauth.server.OAuthStoreReadResult.Fenced.class,
            com.revetsec.oauth.server.OAuthStoreReadResult.Unavailable.class,com.revetsec.oauth.server.OAuthStoreTransaction.Purpose.class,
            com.revetsec.totp.TotpStoreCommitReceipt.class,com.revetsec.webauthn.WebAuthnStoreCommitReceipt.class,
            com.revetsec.webauthn.WebAuthnStoreReadResult.Fenced.class
        };
        require(storeTypes.length==15,"joined store declaration count");
        for(Class<?> type:storeTypes) require(type.getConstructors().length==0,"store carrier restricted construction");
        Class<?>[] reconciliations={
            TotpEnrollmentRequestResult.ReconciliationRequired.class,TotpEnrollmentResult.ReconciliationRequired.class,
            TotpVerificationResult.ReconciliationRequired.class,RecoveryCodeUseResult.ReconciliationRequired.class,
            RecoveryCodeRotationResult.ReconciliationRequired.class,TotpFactorRemovalResult.ReconciliationRequired.class,
            TotpEnrollmentCancellationResult.ReconciliationRequired.class,TotpNamespaceInitializationResult.ReconciliationRequired.class,
            TotpStoreResealResult.ReconciliationRequired.class,WebAuthnRegistrationRequestResult.ReconciliationRequired.class,
            WebAuthnAuthenticationRequestResult.ReconciliationRequired.class,WebAuthnRegistrationResult.ReconciliationRequired.class,
            WebAuthnAuthenticationResult.ReconciliationRequired.class,WebAuthnCredentialRemovalResult.ReconciliationRequired.class,
            WebAuthnAccountDisableResult.ReconciliationRequired.class
        };
        require(reconciliations.length==15,"joined reconciliation declaration count");
        for(Class<?> type:reconciliations) {
            require(java.lang.reflect.Modifier.isFinal(type.getModifiers()) && type.getConstructors().length==0,
                "reconciliation marker restricted construction");
            require(type.getDeclaredFields().length==0 && type.getDeclaredMethods().length==0,
                "reconciliation marker carries no payload or factory");
            require(type.getSuperclass().isSealed() && Arrays.asList(type.getSuperclass().getPermittedSubclasses()).contains(type),
                "reconciliation marker belongs to its sealed family");
        }
        String authority="A".repeat(43),recovery="B".repeat(42)+"A",generation="C".repeat(42)+"A";
        var admission=StoreAdmission.fromIdentifiers(authority,recovery);
        var healthy=StoreTimeObservation.Healthy.fromObservation(admission,generation,NOW,Duration.ZERO);
        var unavailable=StoreTimeObservation.Unavailable.fromAdmission(admission);
        var timing=StoreCommitTiming.fromTimes(healthy,null);
        require(admission.getAuthorityId().equals(authority) && admission.getRecoveryGeneration().equals(recovery),"admission transport");
        require(healthy.getClockGeneration().equals(generation) && healthy.getObservedAt().equals(NOW)
            && healthy.getMaximumUtcError().equals(Duration.ZERO) && timing.getCompletedTime().isEmpty(),"exact observation and absent completion");
        require(unavailable.getAdmission().getRecoveryGeneration().equals(recovery),"time-unavailable preserves admission");
        var totp=TotpStoreCommitReceipt.fromCommittedTiming(timing);
        var webauthn=WebAuthnStoreCommitReceipt.fromCommittedTiming(timing);
        var issuer=OAuthStoreCommitReceipt.fromCommittedTiming(timing);
        require(totp.getStatus()==TotpStoreCommitResult.COMMITTED && webauthn.getStatus()==WebAuthnStoreCommitResult.COMMITTED
            && issuer.getStatus()==OAuthStoreCommitStatus.COMMITTED && issuer.getAdmission().isPresent(),"contextual committed facts");
        require(totp.getTiming().orElseThrow().getCompletedTime().isEmpty()
            && webauthn.getTiming().orElseThrow().getCompletedTime().isEmpty()
            && issuer.getTiming().orElseThrow().getCompletedTime().isEmpty(),"missing completion is not a fabricated sample");
        var fence=OAuthStoreCommitReceipt.fromFenceAdmission(admission);
        require(fence.getStatus()==OAuthStoreCommitStatus.COMMITTED && fence.getTiming().isEmpty() && fence.getAdmission().isPresent(),"fence-only factual shape");
        require(TotpStoreCommitReceipt.unknownInstance().getStatus()==TotpStoreCommitResult.UNKNOWN
            && WebAuthnStoreCommitReceipt.unknownInstance().getStatus()==WebAuthnStoreCommitResult.UNKNOWN
            && OAuthStoreCommitReceipt.unknownInstance().getAdmission().isEmpty(),"unknown carries no invented timing or admission");
        for(String name:List.of("TIME_UNAVAILABLE","TIME_BEFORE_FLOOR","TIME_EXPIRED")) {
            require(TotpStoreCommitReceipt.fromRefusal(TotpStoreCommitResult.valueOf(name)).getTiming().isEmpty(),"TOTP definitive temporal refusal");
            require(WebAuthnStoreCommitReceipt.fromRefusal(WebAuthnStoreCommitResult.valueOf(name)).getTiming().isEmpty(),"WebAuthn definitive temporal refusal");
            require(OAuthStoreCommitReceipt.fromRefusal(OAuthStoreCommitStatus.valueOf(name)).getAdmission().isEmpty(),"issuer definitive temporal refusal");
        }
        require(TotpUnavailableReason.valueOf("ATTEMPT_INCOMPLETE")!=null
            && TotpUnavailableReason.valueOf("TIME_AUTHORITY_UNAVAILABLE")!=null
            && TotpUnavailableReason.valueOf("CLOCK_HEALTH_UNCONFIRMED")!=null
            && OAuthServerException.Reason.valueOf("COMMIT_CONFIRMED_NOT_ADMITTED")!=null,"fixed service classifications");
        require(OAuthAuthorizationServer.class.getMethod("initializeFreshIssuer").getReturnType()==OAuthStoreCommitReceipt.class
            && OAuthAuthorizationServer.class.getMethod("resealStoreEntry",OAuthStoreKey.class).getReturnType()==OAuthStoreCommitReceipt.class
            && WebAuthnRelyingParty.class.getMethod("resealStoreEntry",WebAuthnStoreKey.class).getReturnType()==WebAuthnStoreCommitReceipt.class,
            "raw maintenance returns factual receipts");
        require(!admission.toString().contains(authority) && !healthy.toString().contains(generation)
            && !issuer.toString().contains(recovery),"joined carrier redaction");
    }

	/** Compile against every exported type that the behavioral consumer calls do not otherwise touch. */
	private static void exerciseAdditionalExportedTypes() {
		try {
			KeyImports.publicKeyFromSpkiDer(new byte[65_537]);
			throw new AssertionError("Oversized packaged key input was accepted");
		} catch (KeyImportException expected) {
			require(expected.getReason() == KeyImportException.Reason.INPUT_TOO_LARGE
					&& expected.getCategory() == ErrorCategory.MALFORMED_INPUT && expected.getCause() == null,
					"packaged key import has a fixed value-free size rejection");
		}
		OidcLogoutHintParseResult invalidLogoutHint = OidcLogoutHint.fromSerializedFormResult("{}");
		require(invalidLogoutHint instanceof OidcLogoutHintParseResult.Rejected,
				"packaged logout hint parser rejects a value-free malformed envelope");
		exerciseExportedTypes("com.revetsec", new Class<?>[] {
			BrowserBinding.class, BrowserRequestOriginPolicy.class, BrowserRequestOriginPolicy.Builder.class,
			BrowserRequestOriginResult.class, BrowserRequestOriginResult.Allowed.class,
			BrowserRequestOriginResult.Basis.class, BrowserRequestOriginResult.Reason.class,
			BrowserRequestOriginResult.Rejected.class, KeyImportException.class,
			KeyImportException.Reason.class, KeyImports.class,
			OperationBinding.class, InvalidSealedStateException.class, StoreAdmission.class,
			StoreTimeObservation.class, StoreTimeObservation.Healthy.class,
			StoreTimeObservation.Unavailable.class, StoreTemporalCondition.class,
			StoreCommitTiming.class
		});
		exerciseExportedTypes("com.revetsec.jose", new Class<?>[] {
			JwksParseResult.class, JwksParseResult.Succeeded.class, JwksParseResult.Rejected.class, JwksPublisher.class,
			JwksPublisher.Builder.class, JwksResponse.class, JwtValidationException.class, MalformedJoseInputException.class,
			PublishedJwk.class, PublishedJwk.Builder.class, UnsupportedJoseFeatureException.class
		});
		exerciseExportedTypes("com.revetsec.oauth", new Class<?>[] {
			DpopKey.class, DpopKeyParseResult.class,
			DpopKeyParseResult.Rejected.class, DpopKeyParseResult.Succeeded.class,
			DpopRequestSigner.class, DpopResponseResult.class,
			DpopResponseResult.NoRetry.class, DpopResponseResult.Reason.class,
			DpopResponseResult.Rejected.class, DpopResponseResult.RetryPrepared.class,
			DpopSignedRequest.class, ProtectedResourceDocument.class,
			ProtectedResourceDocumentParseResult.class, ProtectedResourceDocumentParseResult.Reason.class,
			ProtectedResourceDocumentParseResult.Rejected.class, ProtectedResourceDocumentParseResult.Succeeded.class,
			ResourceChallenge.class, ResourceChallenge.Scheme.class,
			ResourceChallengeParseResult.class, ResourceChallengeParseResult.Reason.class,
			ResourceChallengeParseResult.Rejected.class, ResourceChallengeParseResult.Succeeded.class,
			ResourceDiscoveryOptions.class, ResourceDiscoveryOptions.Builder.class,
			StepUpRequirements.class, StepUpRequirements.Builder.class,
			AccessTokenAcquisitionResult.class, AccessTokenAcquisitionResult.Succeeded.class,
			AccessTokenAcquisitionResult.Rejected.class, AccessTokenValidationResult.RejectedEndpoint.class,
			AuthorizationCompletionResult.RejectedAuthorizationError.class,
			AuthorizationCompletionResult.RejectedEndpoint.class, AuthorizationStartResult.class, AuthorizationStartResult.Prepared.class,
			AuthorizationStartResult.RejectedEndpoint.class, AuthorizationStartResult.Rejected.class, AuthorizationStartResult.Unavailable.class,
			AuthorizationResponseParseResult.class,
			AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponseParseResult.Rejected.class,
			AuthorizationServerMetadataParseResult.class, OAuthEndpointError.class,
			com.revetsec.oauth.OAuthRevocationResult.class, com.revetsec.oauth.OAuthRevocationResult.Succeeded.class,
			com.revetsec.oauth.OAuthRevocationResult.Rejected.class, OAuthTokenRequestResult.class,
			OAuthTokenRequestResult.Succeeded.class, OAuthTokenRequestResult.Rejected.class,
			OAuthTokenExchangeResult.class, OAuthTokenExchangeResult.AccessTokenIssued.class,
			OAuthTokenExchangeResult.SecurityTokenIssued.class, OAuthTokenExchangeResult.Rejected.class,
			SecurityToken.class, SecurityTokenType.class, TokenExchangeRequest.class, TokenExchangeRequest.Builder.class,
			DpopAccessTokenValidator.class, DpopAccessTokenValidator.Builder.class, DpopAccessTokenResult.class,
			DpopAccessTokenResult.Succeeded.class, DpopAccessTokenResult.NotPresented.class, DpopAccessTokenResult.Rejected.class,
			DpopAccessTokenResult.RejectedEndpoint.class, DpopChallenge.class, DpopChallenge.Builder.class, DpopError.class,
			DpopReplayCache.class, DpopReplayCache.MarkResult.class, InMemoryDpopReplayCache.class,
			DeviceAuthorization.class, DeviceAuthorizationResult.class, DeviceAuthorizationResult.Started.class,
			DeviceAuthorizationResult.Expired.class, DeviceAuthorizationResult.Rejected.class, DeviceTokenPollResult.class, DeviceTokenPollResult.Retryable.class,
			DeviceTokenPollResult.Succeeded.class, DeviceTokenPollResult.Rejected.class, DeviceTokenPollResult.Closed.class,
			DeviceTokenPollResult.Reason.class, DeviceTokenPollResult.RetryReason.class, PendingAuthorizationSaveResult.class
		});
		exerciseExportedTypes("com.revetsec.oidc", new Class<?>[] {
			BackendIdTokenResult.class, BackendIdTokenResult.Reason.class,
			BackendIdTokenResult.Rejected.class, BackendIdTokenResult.Succeeded.class,
			BackendIdTokenValidator.class, BackendIdTokenValidator.AppleBuilder.class,
			BackendIdTokenValidator.GoogleBuilder.class, BackendIdentity.class,
			BackendIdentity.Provider.class, DelegatedRefreshCleanupStore.class,
			DelegatedRefreshCleanupStore.Status.class, DelegatedRefreshCoordinator.class,
			DelegatedRefreshCoordinator.Builder.class, DelegatedRefreshCoordinator.ResealStatus.class,
			DelegatedRefreshResult.class, DelegatedRefreshResult.InProgress.class,
			DelegatedRefreshResult.Ready.class, DelegatedRefreshResult.Reason.class,
			DelegatedRefreshResult.ReauthenticationRequired.class, DelegatedRefreshResult.RecoveryRequired.class,
			DelegatedRefreshResult.Unavailable.class, DelegatedRefreshSeedResult.class,
			DelegatedRefreshSeedResult.Prepared.class, DelegatedRefreshSeedResult.Reason.class,
			DelegatedRefreshSeedResult.Rejected.class, DelegatedRefreshStore.class,
			DelegatedRefreshStore.Change.class, DelegatedRefreshStore.ChangeStatus.class,
			DelegatedRefreshStore.ReadResult.class, DelegatedRefreshStore.ReadResult.Closed.class,
			DelegatedRefreshStore.ReadResult.Found.class, DelegatedRefreshStore.ReadResult.Invalid.class,
			DelegatedRefreshStore.ReadResult.Missing.class, DelegatedRefreshStore.ReadResult.Unavailable.class,
			DelegatedRefreshStore.Snapshot.class, DelegatedRefreshStore.Snapshot.Builder.class,
			OidcAuthenticationResult.RejectedAuthorizationError.class, OidcAuthenticationResult.RejectedEndpoint.class,
			OidcDeviceAuthentication.class, OidcDeviceAuthenticationStartResult.class, OidcDeviceAuthenticationStartResult.Started.class,
			OidcDeviceAuthenticationStartResult.Expired.class, OidcDeviceAuthenticationStartResult.Rejected.class,
			OidcDevicePollResult.class, OidcDevicePollResult.Closed.class, OidcDevicePollResult.Retryable.class,
			OidcDevicePollResult.Rejected.class, OidcDevicePollResult.RejectedIdToken.class, OidcDevicePollResult.Succeeded.class,
			OidcLogoutException.class, OidcLogoutException.Reason.class, OidcLogoutHint.class,
			OidcLogoutHintParseResult.class, OidcLogoutHintParseResult.Parsed.class,
			OidcLogoutHintParseResult.Rejected.class, OidcLogoutRequest.class, OidcLogoutResult.class,
			OidcLogoutResult.Returned.class, OidcLogoutResult.Rejected.class, OidcLogoutResult.Reason.class,
            OidcBackChannelLogoutResult.class, OidcBackChannelLogoutResult.Verified.class,
            OidcBackChannelLogoutResult.Rejected.class, OidcBackChannelLogoutResult.Unavailable.class,
            OidcBackChannelLogoutResult.Reason.class,
			PendingOidcLogout.class, PendingOidcLogoutSource.class,
			OidcProviderMetadataParseResult.class, OidcRefreshResult.class, OidcRefreshResult.Succeeded.class,
			OidcRefreshResult.Rejected.class, OidcRefreshResult.RejectedEndpoint.class, OidcRefreshResult.Unverified.class,
			OidcRefreshResult.UnverifiedReason.class,
			OidcSessionReferenceParseResult.class, OidcSessionReferenceParseResult.Succeeded.class,
			OidcSessionReferenceParseResult.Rejected.class, OidcUserInfoResult.class, OidcUserInfoResult.Succeeded.class,
			OidcUserInfoResult.Rejected.class, OidcUserInfoResult.RejectedEndpoint.class
		});
		exerciseExportedTypes("com.revetsec.password", new Class<?>[] {
			Argon2idParameters.class, LegacyPasswordPreparation.class, PasswordHash.class, PasswordHashResult.class,
			PasswordHasher.class, PasswordPepperKey.class, PasswordPepperSnapshot.class, PasswordPepperSnapshotResult.class,
			PasswordPepperSource.class, PasswordRejectionReason.class, PasswordUnavailableReason.class,
			PasswordVerificationLimits.class, PasswordVerificationResult.class, PasswordWorkGate.class, Pbkdf2Hmac.class
		});
		exerciseExportedTypes("com.revetsec.saml", new Class<?>[] {
			SamlSessionReferenceParseResult.class, SamlSessionReferenceSealResult.class,
			SamlSessionReferenceSealResult.Succeeded.class, SamlSessionReferenceSealResult.TooLarge.class,
			SamlSessionReferenceSealResult.Unavailable.class
		});
		exerciseExportedTypes("com.revetsec.scim", new Class<?>[] {
			ScimResourceWorkLimitException.class
		});
		exerciseExportedTypes("com.revetsec.totp", new Class<?>[] {
			InMemoryTotpStore.class, RecoveryCodeRotationResult.class, RecoveryCodeUse.class, RecoveryCodeUseResult.class,
			RecoveryCodes.class, TotpAuthenticationMethod.class, TotpAuthenticator.class, TotpEnrollment.class,
			TotpEnrollmentCancellationResult.class, TotpEnrollmentOptions.class, TotpEnrollmentRequestResult.class,
			TotpEnrollmentResult.class, TotpFactor.class, TotpFactorRemovalResult.class,
			TotpNamespaceInitializationResult.class, TotpPendingEnrollment.class, TotpRecoveryContext.class,
			TotpRecoveryGate.class, TotpRejectionReason.class, TotpStatus.class, TotpStatusResult.class, TotpStore.class,
			TotpStoreCommitResult.class, TotpStoreCommitReceipt.class, TotpStoreEntry.class, TotpStoreKey.class, TotpStoreReadResult.class,
			TotpStoreRecord.class, TotpStoreResealResult.class, TotpStoreSnapshot.class, TotpStoreWrite.class,
			TotpUnavailableReason.class, TotpVerification.class, TotpVerificationResult.class,
			TotpEnrollmentRequestResult.ReconciliationRequired.class,
			TotpEnrollmentResult.ReconciliationRequired.class, TotpVerificationResult.ReconciliationRequired.class,
			RecoveryCodeUseResult.ReconciliationRequired.class, RecoveryCodeRotationResult.ReconciliationRequired.class,
			TotpFactorRemovalResult.ReconciliationRequired.class,
			TotpEnrollmentCancellationResult.ReconciliationRequired.class,
			TotpNamespaceInitializationResult.ReconciliationRequired.class,
			TotpStoreResealResult.ReconciliationRequired.class,
			TotpFactorImport.class, TotpFactorImport.Builder.class, TotpFactorImportResult.class,
			TotpFactorImportResult.Imported.class, TotpFactorImportResult.AlreadyPresent.class,
			TotpFactorImportResult.Rejected.class, TotpFactorImportResult.Unavailable.class,
			TotpFactorImportResult.Indeterminate.class, TotpFactorImportResult.ReconciliationRequired.class
		});
		exerciseExportedTypes("com.revetsec.webauthn", new Class<?>[] {
			WebAuthnReauthentication.class, WebAuthnReauthenticationResult.class,
			WebAuthnReauthenticationResult.Succeeded.class, WebAuthnReauthenticationResult.Rejected.class,
			WebAuthnReauthenticationResult.Unavailable.class, WebAuthnReauthenticationResult.Indeterminate.class,
			WebAuthnReauthenticationResult.ReconciliationRequired.class,
			WebAuthnRegistrationMode.class, WebAuthnSecondFactor.class, WebAuthnSecondFactorResult.class,
			WebAuthnSecondFactorResult.Succeeded.class, WebAuthnSecondFactorResult.Rejected.class,
			WebAuthnSecondFactorResult.Unavailable.class, WebAuthnSecondFactorResult.Indeterminate.class,
			WebAuthnSecondFactorResult.ReconciliationRequired.class, WebAuthnUserVerificationResult.class,
			WebAuthnUserVerificationResult.Established.class, WebAuthnUserVerificationResult.Rejected.class,
			WebAuthnUserVerificationResult.Unavailable.class, WebAuthnUserVerificationResult.Indeterminate.class,
			WebAuthnUserVerificationResult.ReconciliationRequired.class,
			WebAuthnCredentialImport.class, WebAuthnCredentialImport.Builder.class, WebAuthnCredentialImportResult.class,
			WebAuthnCredentialImportResult.Imported.class, WebAuthnCredentialImportResult.AlreadyPresent.class,
			WebAuthnCredentialImportResult.Rejected.class, WebAuthnCredentialImportResult.Unavailable.class,
			WebAuthnCredentialImportResult.Indeterminate.class, WebAuthnCredentialImportResult.ReconciliationRequired.class
		});
		var requirements = StepUpRequirements.builder().acrValues(List.of("strong")).maxAge(Duration.ofSeconds(90)).build();
		var parsed = ResourceChallenge.fromHeaderValuesResult(List.of(
			"Bearer error=\"insufficient_user_authentication\", acr_values=\"strong\", max_age=\"90\""));
		require(parsed instanceof ResourceChallengeParseResult.Succeeded success
			&& success.getChallenges().size() == 1
			&& success.getChallenges().get(0).getStepUpRequirements().orElseThrow().getAcrValues().equals(requirements.getAcrValues())
			&& success.getChallenges().get(0).getStepUpRequirements().orElseThrow().getMaxAge().equals(requirements.getMaxAge()),
			"portable step-up requirements");
		require(!ResourceDiscoveryOptions.fromDefaults().isInsecureLoopbackAllowed(), "discovery defaults");
		String resource = "https://resource.example/mcp";
		String json = "{\"resource\":\"" + resource + "\",\"authorization_servers\":[\"" + ISSUER + "\"]}";
		require(ProtectedResourceDocument.fromJsonResult(URI.create(resource), json)
				instanceof ProtectedResourceDocumentParseResult.Succeeded document
				&& document.getDocument().getAuthorizationServers().equals(List.of(ISSUER)), "exact protected resource");
		require(ProtectedResourceDocument.fromJsonResult(URI.create(resource + "/"), json)
				instanceof ProtectedResourceDocumentParseResult.Rejected, "resource binding");
		require(ResourceChallenge.fromHeaderValuesResult(List.of("Bearer realm=\"unterminated"))
				instanceof ResourceChallengeParseResult.Rejected, "invalid challenge");
		var apple = BackendIdTokenValidator.withAppleBundleId("example.consumer").clock(null).build();
		var google = BackendIdTokenValidator.withGoogleWebClientId("example.consumer").hostedDomain(null).build();
		for (var verifier : List.of(apple, google))
			require(verifier.validateResult("é", "one-use", Duration.ofSeconds(1)) instanceof BackendIdTokenResult.Rejected denial
					&& denial.getReason() == BackendIdTokenResult.Reason.MALFORMED, "local identity refusal");
		require(DpopRequestSigner.fromDefaults() != null, "proof signer");
		exerciseRemainingExportedTypes();
	}

	/** Compile against the recursively nested exported types not exercised elsewhere. */
	private static void exerciseRemainingExportedTypes() {
		exerciseExportedTypes("com.revetsec.oauth", new Class<?>[] {
			DpopKey.class, DpopKeyParseResult.class,
			DpopKeyParseResult.Rejected.class, DpopKeyParseResult.Succeeded.class,
			DpopRequestSigner.class, DpopResponseResult.class,
			DpopResponseResult.NoRetry.class, DpopResponseResult.Reason.class,
			DpopResponseResult.Rejected.class, DpopResponseResult.RetryPrepared.class,
			DpopSignedRequest.class, ProtectedResourceDocument.class,
			ProtectedResourceDocumentParseResult.class, ProtectedResourceDocumentParseResult.Reason.class,
			ProtectedResourceDocumentParseResult.Rejected.class, ProtectedResourceDocumentParseResult.Succeeded.class,
			ResourceChallenge.class, ResourceChallenge.Scheme.class,
			ResourceChallengeParseResult.class, ResourceChallengeParseResult.Reason.class,
			ResourceChallengeParseResult.Rejected.class, ResourceChallengeParseResult.Succeeded.class,
			ResourceDiscoveryOptions.class, ResourceDiscoveryOptions.Builder.class,
			StepUpRequirements.class, StepUpRequirements.Builder.class,
			AuthorizationServerMetadataParseResult.Rejected.class, AuthorizationServerMetadataParseResult.Succeeded.class
		});
		exerciseExportedTypes("com.revetsec.oauth.server", new Class<?>[] {
			OAuthIssuerCallerResult.class, OAuthIssuerCallerResult.BearerRejected.class,
			OAuthIssuerCallerResult.Client.class, OAuthIssuerCallerResult.DpopRejected.class,
			OAuthIssuerCallerResult.NotPresented.class, OAuthIssuerCallerResult.Rejected.class,
			OAuthIssuerCallerResult.User.class, OAuthIssuerDpopPolicy.class,
			OAuthIssuerDpopPolicy.Builder.class,
			OAuthAuthorizationServer.Builder.class, OAuthIdentityAssertionContext.class, OAuthIdentityAssertionIssuerHint.class
		});
		exerciseExportedTypes("com.revetsec.oidc", new Class<?>[] {
			BackendIdTokenResult.class, BackendIdTokenResult.Reason.class,
			BackendIdTokenResult.Rejected.class, BackendIdTokenResult.Succeeded.class,
			BackendIdTokenValidator.class, BackendIdTokenValidator.AppleBuilder.class,
			BackendIdTokenValidator.GoogleBuilder.class, BackendIdentity.class,
			BackendIdentity.Provider.class, DelegatedRefreshCleanupStore.class,
			DelegatedRefreshCleanupStore.Status.class, DelegatedRefreshCoordinator.class,
			DelegatedRefreshCoordinator.Builder.class, DelegatedRefreshCoordinator.ResealStatus.class,
			DelegatedRefreshResult.class, DelegatedRefreshResult.InProgress.class,
			DelegatedRefreshResult.Ready.class, DelegatedRefreshResult.Reason.class,
			DelegatedRefreshResult.ReauthenticationRequired.class, DelegatedRefreshResult.RecoveryRequired.class,
			DelegatedRefreshResult.Unavailable.class, DelegatedRefreshSeedResult.class,
			DelegatedRefreshSeedResult.Prepared.class, DelegatedRefreshSeedResult.Reason.class,
			DelegatedRefreshSeedResult.Rejected.class, DelegatedRefreshStore.class,
			DelegatedRefreshStore.Change.class, DelegatedRefreshStore.ChangeStatus.class,
			DelegatedRefreshStore.ReadResult.class, DelegatedRefreshStore.ReadResult.Closed.class,
			DelegatedRefreshStore.ReadResult.Found.class, DelegatedRefreshStore.ReadResult.Invalid.class,
			DelegatedRefreshStore.ReadResult.Missing.class, DelegatedRefreshStore.ReadResult.Unavailable.class,
			DelegatedRefreshStore.Snapshot.class, DelegatedRefreshStore.Snapshot.Builder.class,
			OidcProviderMetadataParseResult.Rejected.class
		});
		exerciseExportedTypes("com.revetsec.password", new Class<?>[] {
			PasswordHashResult.Rejected.class, PasswordHashResult.Succeeded.class, PasswordHashResult.Unavailable.class,
			PasswordHasher.Builder.class, PasswordPepperSnapshot.Builder.class, PasswordPepperSnapshotResult.Available.class,
			PasswordPepperSnapshotResult.Unavailable.class, PasswordVerificationLimits.Builder.class,
			PasswordVerificationResult.Matched.class, PasswordVerificationResult.NotMatched.class,
			PasswordVerificationResult.Rejected.class, PasswordVerificationResult.Unavailable.class
		});
		exerciseExportedTypes("com.revetsec.saml", new Class<?>[] {
			SamlAttributeValue.Kind.class, SamlAuthenticationRequestOptions.Builder.class,
			SamlAuthenticationRequestResult.PostPrepared.class, SamlAuthenticationRequestResult.Prepared.class,
			SamlAuthenticationRequestResult.Rejected.class, SamlAuthenticationRequestResult.Unavailable.class,
			SamlAuthenticationResult.Indeterminate.class, SamlAuthenticationResult.Reason.class,
			SamlAuthenticationResult.Rejected.class, SamlAuthenticationResult.StatusCode.class,
			SamlAuthenticationResult.StatusReceived.class, SamlAuthenticationResult.Succeeded.class,
			SamlAuthenticationResult.Unavailable.class, SamlIdentityProvider.Builder.class,
			SamlIdentityProviderMetadata.Endpoint.class, SamlIdentityProviderMetadata.EndpointProblem.class,
			SamlIdentityProviderMetadataResult.Parsed.class, SamlIdentityProviderMetadataResult.Reason.class,
			SamlIdentityProviderMetadataResult.Rejected.class,
			SamlIdentityProviderMetadataResult.Unavailable.class, SamlLogoutPostResult.Prepared.class,
			SamlLogoutPostResult.Rejected.class, SamlLogoutPostResult.Unavailable.class,
			SamlLogoutRedirectResult.Prepared.class, SamlLogoutRedirectResult.Rejected.class,
			SamlLogoutRedirectResult.Unavailable.class, SamlLogoutRequestResult.Accepted.class,
			SamlLogoutRequestResult.Indeterminate.class, SamlLogoutRequestResult.Rejected.class,
			SamlLogoutRequestResult.Unavailable.class, SamlLogoutResponsePostResult.Prepared.class,
			SamlLogoutResponsePostResult.Rejected.class, SamlLogoutResponsePostResult.Unavailable.class,
			SamlLogoutResponseRedirectResult.Prepared.class, SamlLogoutResponseRedirectResult.Rejected.class,
			SamlLogoutResponseRedirectResult.Unavailable.class, SamlLogoutResult.Indeterminate.class,
			SamlLogoutResult.Rejected.class, SamlLogoutResult.StatusReceived.class, SamlLogoutResult.Succeeded.class,
			SamlLogoutResult.Unavailable.class, SamlObserver.Operation.class, SamlObserver.Outcome.class,
			SamlPendingConsumeResult.Consumed.class, SamlPendingConsumeResult.Indeterminate.class,
			SamlPendingConsumeResult.Missing.class, SamlPendingConsumeResult.Unavailable.class,
			SamlPostBindingMessage.Kind.class, SamlPostBindingParseResult.Parsed.class,
			SamlPostBindingParseResult.Reason.class, SamlPostBindingParseResult.Rejected.class,
			SamlRedirectBindingMessage.Kind.class, SamlRedirectBindingParseResult.Parsed.class,
			SamlRedirectBindingParseResult.Rejected.class, SamlReplayCache.MarkResult.class,
			SamlServiceProvider.Builder.class, SamlServiceProviderMetadataResult.Generated.class,
			SamlServiceProviderMetadataResult.Rejected.class, SamlServiceProviderMetadataResult.Unavailable.class,
			SamlSessionReferenceParseResult.Reason.class, SamlSessionReferenceParseResult.Rejected.class,
			SamlSessionReferenceParseResult.RejectedSealedState.class, SamlSessionReferenceParseResult.Succeeded.class
		});
		exerciseExportedTypes("com.revetsec.scim", new Class<?>[] {
			ScimAttributeDefinition.Builder.class, ScimAttributePathParseResult.Rejected.class,
			ScimAttributePathParseResult.Succeeded.class, ScimAttributeSelectionResult.Rejected.class,
			ScimAttributeSelectionResult.Succeeded.class, ScimAuthenticationScheme.Builder.class,
			ScimCompatibility.Builder.class, ScimContentTypeResult.Accepted.class, ScimContentTypeResult.Rejected.class,
			ScimEnterpriseUser.class, ScimFilter.And.class, ScimFilter.Comparison.class, ScimFilter.Not.class,
			ScimFilter.Or.class, ScimFilter.Present.class, ScimFilter.ValuePath.class,
			ScimFilterEvaluationResult.Rejected.class, ScimFilterEvaluationResult.Succeeded.class,
			ScimFilterLimits.Builder.class, ScimFilterParseResult.Rejected.class, ScimFilterParseResult.Succeeded.class,
			ScimFilterPolicy.Builder.class, ScimFilterValue.BooleanValue.class, ScimFilterValue.NullValue.class,
			ScimFilterValue.NumberValue.class, ScimFilterValue.StringValue.class, ScimGroup.class,
			ScimIfMatchResult.Rejected.class, ScimIfMatchResult.Satisfied.class, ScimIfNoneMatchResult.NotModified.class,
			ScimIfNoneMatchResult.Proceed.class, ScimIfNoneMatchResult.Rejected.class, ScimLimits.Builder.class,
			ScimListPage.Builder.class, ScimMembershipPatch.Kind.class, ScimMembershipPatch.Step.class,
			ScimMembershipPatchResult.Reduced.class, ScimMembershipPatchResult.Rejected.class,
			ScimMembershipPatchResult.RequiresFullEvaluation.class, ScimObserver.Operation.class, ScimObserver.Outcome.class,
			ScimPaginationConfig.Builder.class, ScimPatchApplicationResult.Rejected.class,
			ScimPatchApplicationResult.Succeeded.class, ScimPatchParseResult.Rejected.class,
			ScimPatchParseResult.Succeeded.class, ScimQueryParseResult.Rejected.class, ScimQueryParseResult.Succeeded.class,
			ScimResource.Builder.class, ScimResource.Copier.class, ScimResourceParseResult.Rejected.class,
			ScimResourceParseResult.Succeeded.class, ScimResourceType.Builder.class, ScimResponseResult.Prepared.class,
			ScimResponseResult.Rejected.class, ScimSchema.Builder.class, ScimServiceProvider.Builder.class,
			ScimServiceProvider.Copier.class, ScimServiceProviderConfig.Builder.class, ScimStringMatchResult.Matched.class,
			ScimStringMatchResult.Unsupported.class, ScimUser.class
		});
		exerciseExportedTypes("com.revetsec.totp", new Class<?>[] {
			InMemoryTotpStore.Builder.class, RecoveryCodeRotationResult.Indeterminate.class,
			RecoveryCodeRotationResult.Rejected.class, RecoveryCodeRotationResult.Succeeded.class,
			RecoveryCodeRotationResult.Unavailable.class, RecoveryCodeUseResult.Indeterminate.class,
			RecoveryCodeUseResult.Rejected.class, RecoveryCodeUseResult.Succeeded.class,
			RecoveryCodeUseResult.Throttled.class, RecoveryCodeUseResult.Unavailable.class, TotpAuthenticator.Builder.class,
			TotpEnrollmentCancellationResult.Indeterminate.class, TotpEnrollmentCancellationResult.Rejected.class,
			TotpEnrollmentCancellationResult.Succeeded.class, TotpEnrollmentCancellationResult.Unavailable.class,
			TotpEnrollmentOptions.Builder.class, TotpEnrollmentRequestResult.Indeterminate.class,
			TotpEnrollmentRequestResult.Prepared.class, TotpEnrollmentRequestResult.Rejected.class,
			TotpEnrollmentRequestResult.Throttled.class, TotpEnrollmentRequestResult.Unavailable.class,
			TotpEnrollmentResult.Indeterminate.class, TotpEnrollmentResult.Rejected.class,
			TotpEnrollmentResult.Succeeded.class, TotpEnrollmentResult.Throttled.class,
			TotpEnrollmentResult.Unavailable.class, TotpFactorRemovalResult.Indeterminate.class,
			TotpFactorRemovalResult.Rejected.class, TotpFactorRemovalResult.Succeeded.class,
			TotpFactorRemovalResult.Unavailable.class, TotpNamespaceInitializationResult.AlreadyInitialized.class,
			TotpNamespaceInitializationResult.Indeterminate.class, TotpNamespaceInitializationResult.Initialized.class,
			TotpNamespaceInitializationResult.Unavailable.class, TotpRecoveryContext.Purpose.class,
			TotpRecoveryGate.Permit.class, TotpStatusResult.Absent.class, TotpStatusResult.Present.class,
			TotpStatusResult.Unavailable.class, TotpStoreEntry.Absent.class, TotpStoreEntry.Present.class,
			TotpStoreKey.Kind.class, TotpStoreReadResult.Available.class, TotpStoreReadResult.Fenced.class,
			TotpStoreReadResult.Unavailable.class, TotpStoreResealResult.Absent.class,
			TotpStoreResealResult.AlreadyCurrent.class, TotpStoreResealResult.Indeterminate.class,
			TotpStoreResealResult.Resealed.class, TotpStoreResealResult.Unavailable.class, TotpStoreWrite.Mutation.class,
			TotpStoreWrite.Mutation.Kind.class, TotpStoreWrite.Purpose.class, TotpVerificationResult.Indeterminate.class,
			TotpVerificationResult.Rejected.class, TotpVerificationResult.Succeeded.class,
			TotpVerificationResult.Throttled.class, TotpVerificationResult.Unavailable.class
		});
		exerciseExportedTypes("com.revetsec.webauthn", new Class<?>[] {
			WebAuthnAccountDisableResult.Disabled.class, WebAuthnAccountDisableResult.Indeterminate.class,
			WebAuthnAccountDisableResult.Unavailable.class,
			WebAuthnAuthenticationRequestResult.Indeterminate.class, WebAuthnAuthenticationRequestResult.Prepared.class,
			WebAuthnAuthenticationRequestResult.Rejected.class, WebAuthnAuthenticationRequestResult.Unavailable.class,
			WebAuthnAuthenticationResult.Indeterminate.class, WebAuthnAuthenticationResult.Rejected.class,
			WebAuthnAuthenticationResult.Succeeded.class, WebAuthnAuthenticationResult.Unavailable.class,
			WebAuthnCredentialListResult.Listed.class, WebAuthnCredentialListResult.Unavailable.class,
			WebAuthnCredentialRemovalResult.Absent.class, WebAuthnCredentialRemovalResult.Indeterminate.class,
			WebAuthnCredentialRemovalResult.Removed.class, WebAuthnCredentialRemovalResult.Unavailable.class,
			WebAuthnRecoveryGate.Permit.class, WebAuthnRegistrationOptions.Builder.class,
			WebAuthnRegistrationRequestResult.Indeterminate.class, WebAuthnRegistrationRequestResult.Prepared.class,
			WebAuthnRegistrationRequestResult.Rejected.class, WebAuthnRegistrationRequestResult.Unavailable.class,
			WebAuthnRegistrationResult.Indeterminate.class, WebAuthnRegistrationResult.Rejected.class,
			WebAuthnRegistrationResult.Succeeded.class, WebAuthnRegistrationResult.Unavailable.class,
			WebAuthnRelyingParty.Builder.class, WebAuthnSettings.Builder.class, WebAuthnStoreEntry.Absent.class,
			WebAuthnStoreEntry.Present.class, WebAuthnStoreKey.Kind.class, WebAuthnStoreReadResult.Available.class,
			WebAuthnStoreReadResult.Unavailable.class, WebAuthnStoreWrite.Mutation.class,
			WebAuthnStoreWrite.Mutation.Kind.class
		});
	}

	private static void exerciseExportedTypes(@NonNull String packageName, @NonNull Class<?> @NonNull [] types) {
		for (Class<?> type : types)
			require(type.getPackageName().equals(packageName), "packaged public type " + type.getName());
	}

	/**
	 * Exercises issuer keys and the public authorization-server builder without application storage I/O.
	 */
	private static void exerciseIssuerKeys() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		KeyPair pair = generator.generateKeyPair();
		OAuthIssuerSigningKey key = OAuthIssuerSigningKey.fromRsaKeyPair(KEY_ID, pair.getPrivate(), pair.getPublic());
		OAuthIssuerKeySnapshot.Builder builder = OAuthIssuerKeySnapshot.withActiveKey(key);
		OAuthIssuerKeySnapshot snapshot = builder.generation("consumer-generation").publishedAt(NOW.minusSeconds(120))
				.verificationKeys(Map.of(KEY_ID, pair.getPublic())).verificationKeys(null)
				.retirementNotBefore(Map.of(KEY_ID, NOW.plusSeconds(600))).retirementNotBefore(null).build();
		OAuthIssuerKeyProvider provider = OAuthIssuerKeyProvider.fromSnapshot(snapshot);
		require(provider.getSnapshot(Duration.ofSeconds(1)) == snapshot && snapshot.getActiveKey() == key,
				"fixed issuer key provider and immutable active holder");
		require(key.getKeyId().equals(KEY_ID) && key.getPublicKey() != null
				&& snapshot.getVerificationKeys().keySet().equals(Set.of(KEY_ID))
				&& snapshot.getGeneration().equals("consumer-generation") && snapshot.getPublishedAt().equals(NOW.minusSeconds(120))
				&& snapshot.getRetirementNotBefore().isEmpty(), "issuer snapshot projections and null resets");
		require(!key.toString().contains(KEY_ID) && !snapshot.toString().contains(KEY_ID), "issuer key redaction");
  byte[] sealBytes=new byte[32];for(int i=0;i<sealBytes.length;i++)sealBytes[i]=(byte)(i+1);
  OAuthAuthorizationServer server=OAuthAuthorizationServer.withIssuer(ISSUER)
   .authorizationEndpoint(URI.create(ISSUER+"/authorize")).tokenEndpoint(URI.create(ISSUER+"/token")).jwksEndpoint(URI.create(ISSUER+"/jwks"))
   .clientRepository((id,budget)->Optional.empty()).store(new OAuthAuthorizationServerStore(){
    @Override public @NonNull OAuthStoreReadResult read(@NonNull OAuthStoreKey address,@NonNull Duration budget){throw new AssertionError("build touched store");}
    @Override public @NonNull OAuthStoreCommitReceipt commit(@NonNull OAuthStoreTransaction transaction,@NonNull Duration budget){throw new AssertionError("build touched store");}
   }).signingKeys(provider).stateSealer(StateSealer.withActiveKey(SealingKey.fromBase64("consumer-issuer",Base64.getEncoder().encodeToString(sealBytes))).build())
   .resources(Map.of("https://resource.example/mcp",Set.of("read")))
   .clientCredentialsResources(Map.of("https://resource.example/mcp", Set.of("provision")))
   .sharedResources(Set.of("https://resource.example/mcp")).sharedResources(null).sharedResources(Set.of("https://resource.example/mcp"))
   .dpopPolicy(OAuthIssuerDpopPolicy.withReplayCache(InMemoryDpopReplayCache.fromLimit(16))
      .publicOriginsByResource(Map.of("https://resource.example/mcp", URI.create("https://resource.example"))).build())
   .grantPolicy((context,budget)->OAuthAuthorizationDecision.deniedInstance()).clock(Clock.fixed(NOW,ZoneOffset.UTC)).build();
  require(server.getIssuer().equals(ISSUER) && server.getTokenEndpoint().toString().equals(ISSUER+"/token") && server.getAuthorizationEndpoint().orElseThrow().toString().equals(ISSUER+"/authorize")
   && server.getJwksEndpoint()!=null && server.getRevocationEndpoint().isEmpty() && server.getIntrospectionEndpoint().isEmpty(),"public issuer builder/getters without I/O");
  require(server.metadataResponse("GET").getStatusCode()==200 && server.jwksResponse("HEAD").getStatusCode()==200,"public metadata/JWKS endpoints");
  String target = "https://resource.example/mcp";
  require(server.validateDpopCallerResult(target, "POST", "/mcp", List.of(), List.of())
      instanceof OAuthIssuerCallerResult.NotPresented, "missing credentials");
  require(server.validateDpopCallerResult(target, "POST", "/mcp", List.of("DPoP sample"), List.of())
      instanceof OAuthIssuerCallerResult.DpopRejected, "proof required");
  require(server.validateCallerResult(parsedBearer(BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer malformed"))), target)
      instanceof OAuthIssuerCallerResult.BearerRejected, "bearer rejection");
  require(server.tokenResult("GET",null,new byte[0],Map.of()) instanceof OAuthTokenResult.Rejected,"public bounded method result");

	}

	private static void exerciseIssuerApplicationContracts() {
		java.util.function.Function<OAuthIssuerClientAccessTokenResult.Succeeded, String> checkedClientAccessor =
				OAuthIssuerClientAccessTokenResult.Succeeded::getClientId;
		require(checkedClientAccessor != null, "machine token client accessor");
		java.util.function.Function<OAuthIssuerAccessTokenResult.Succeeded, String> checkedGrantAccessor =
				OAuthIssuerAccessTokenResult.Succeeded::getGrantValue;
		String resource = "https://resource.example/mcp";
		OAuthClientSecretVerifier verifier = (id, bytes, budget) -> id.equals("resource-client") && bytes.length == 1 && bytes[0] == 42;
		OAuthServerClientAuthentication authentication = OAuthServerClientAuthentication.fromClientSecretVerifier(verifier);
		OAuthServerClientRegistration.Builder clientBuilder = OAuthServerClientRegistration.withClientId("resource-client")
				.authorizationCodePermitted(false).authentication(authentication).introspectionResources(Set.of(resource)).configurationVersion("v1");
		OAuthServerClientRegistration client = clientBuilder.build();
		OAuthServerClientRepository repository = (id, budget) -> id.equals(client.getClientId()) ? Optional.of(client) : Optional.empty();
		OAuthAuthorizationDecision.Builder decisionBuilder = OAuthAuthorizationDecision.withSubject("app-subject")
				.authorizedScopesByResource(Map.of(resource, Set.of("read")));
		OAuthAuthorizationDecision decision = decisionBuilder.build();
		OAuthGrantPolicy policy = (context, budget) -> decisionForGrant(context);
		if (!verifier.verifiesClientSecret("resource-client", new byte[]{42}, Duration.ofSeconds(1))
				|| repository.findRegisteredClient("resource-client", Duration.ofSeconds(1)).orElseThrow() != client
				|| decision.isDenied() || decision.isRefreshTokenPermitted() || !OAuthAuthorizationDecision.deniedInstance().isDenied()
				|| client.isAuthorizationCodePermitted() || !client.getRedirectUris().isEmpty()
				|| OAuthServerClientAuthentication.publicClientInstance() == authentication || policy == null
				|| checkedGrantAccessor == null)
			throw new IllegalStateException("Issuer application contracts did not retain configuration.");
		exerciseIdentityAssertions(resource);
	}

	/** Exercises client keys and the identity assertion contracts, which only configuration and the issuer itself create. */
	private static void exerciseIdentityAssertions(@NonNull String resource) {
		// The public example key of RFC 7515, Appendix A.3.
		StaticJwksSource keys = StaticJwksSource.fromJwks(parsedJwks(Jwks.fromJsonResult("{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\","
				+ "\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\",\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\"}]}")));
		OAuthServerClientRegistration client = OAuthServerClientRegistration.withClientId("key-client").configurationVersion("v1")
				.authentication(OAuthServerClientAuthentication.fromJwksSource(keys)).redirectUris(List.of(URI.create("https://client.example/callback")))
				.allowedScopesByResource(Map.of(resource, Set.of("read"))).identityAssertionPermitted(true).build();
		OAuthIdentityAssertionIssuer.Builder connection = OAuthIdentityAssertionIssuer.withIssuer("https://idp.example");
		OAuthIdentityAssertionIssuer trusted = connection.connectionId("customer").tenant("tenant").audienceTenant("workspace").jwksSource(keys)
				.allowedAlgorithms(Set.of(JwsAlgorithm.ES256)).build();
		OAuthIdentityAssertionAuthorizer authorizer = new OAuthIdentityAssertionAuthorizer() {
			@Override public @NonNull Optional<@NonNull OAuthIdentityAssertionIssuer> findIssuer(@NonNull OAuthIdentityAssertionIssuerHint hint, @NonNull Duration remainingTime) {
				return hint.getIssuer().equals(trusted.getIssuer()) ? Optional.of(trusted) : Optional.empty();
			}
			@Override public @NonNull OAuthAuthorizationDecision authorizeIdentityAssertion(@NonNull OAuthIdentityAssertionContext context, @NonNull Duration remainingTime) {
				return OAuthAuthorizationDecision.withSubject(context.getConnectionId() + ":" + context.getSubject())
						.authorizedScopesByResource(Map.of(context.getResource(), context.getScopes())).build();
			}
		};
		OAuthIdentityAssertionPolicy.Builder policyBuilder = OAuthIdentityAssertionPolicy.withAuthorizer(authorizer);
		OAuthIdentityAssertionPolicy policy = policyBuilder.maximumAssertionLifetime(Duration.ofMinutes(5)).build();
		require(client.isIdentityAssertionPermitted() && trusted.getConnectionId().equals("customer") && OAuthIdentityAssertionIssuer.fromIssuerAndConnectionId("https://idp.example", "other").getTenant().isEmpty()
				&& trusted.getAllowedAlgorithms().equals(Set.of(JwsAlgorithm.ES256))
				&& policy.getEnabled() && policy.getAuthorizer().orElseThrow() == authorizer && !OAuthIdentityAssertionPolicy.disabledInstance().getEnabled(),
				"identity assertion configuration");
		require(OAuthAuthorizationServer.withIssuer(ISSUER).clientAssertionAlgorithms(Set.of(JwsAlgorithm.ES256)).identityAssertionPolicy(policy) != null,
				"issuer settings for client keys and identity assertions");
	}
	private static void exerciseIssuerStorageCarriers() {
  String nonce = "A".repeat(43);
  OAuthStoreKey key = OAuthStoreKey.fromStoredForm("revetsec:as:1:" + nonce + ":CODE:" + nonce);
  OAuthStoreEntry entry = OAuthStoreEntry.fromStoredForm(key, nonce, Instant.ofEpochSecond(2_000_000_000L), "opaque");
  OAuthAuthorizationServerStore store = new OAuthAuthorizationServerStore() {
   @Override public @NonNull OAuthStoreReadResult read(@NonNull OAuthStoreKey address, @NonNull Duration budget) {
    return OAuthStoreReadResult.Available.fromObservation(address,address.equals(key)?entry:null,
      StoreTimeObservation.Unavailable.fromAdmission(StoreAdmission.fromIdentifiers(nonce,nonce)));
   }
   @Override public @NonNull OAuthStoreCommitReceipt commit(@NonNull OAuthStoreTransaction transaction, @NonNull Duration budget) {
    for (OAuthStoreTransaction.Condition condition : transaction.getConditions()) {
     condition.getKey().getStorageKey(); condition.getExpectedVersion();
    }
    for (OAuthStoreTransaction.Mutation mutation : transaction.getMutations()) {
     mutation.getKey(); mutation.getKind(); mutation.getEntry();
    }
    return OAuthStoreCommitReceipt.unknownInstance();
   }
  };
  if (((OAuthStoreReadResult.Available)store.read(key, Duration.ofSeconds(1))).getEntry().orElseThrow() != entry || entry.getKey().getKind() != OAuthStoreKey.Kind.CODE
    || !entry.getVersion().equals(nonce) || entry.getRetainUntil().getEpochSecond() != 2_000_000_000L
    || !entry.toSealedForm().equals("opaque") || OAuthStoreTransaction.Mutation.Kind.values().length != 2
    || OAuthStoreCommitStatus.values().length != 9) throw new IllegalStateException("Storage carrier linkage failed.");
 }
	private static @NonNull OAuthAuthorizationDecision decisionForGrant(@NonNull OAuthGrantContext context) {
		return OAuthAuthorizationDecision.withSubject(context.getSubject())
				.authorizedScopesByResource(context.getAuthorizedScopesByResource())
				.refreshTokenPermitted(context.isRefreshTokenPermitted()).build();
	}

	private static @NonNull String exerciseJsonModel(@NonNull List<@NonNull String> calledApi) {
		JsonObject.Builder builder = JsonObject.builder();
		JsonObject object = builder
				.put("iss", "https://issuer.example")
				.put("exp", 1_800_000_000L)
				.put("ratio", new BigDecimal("0.50"))
				.put("active", Boolean.TRUE)
				.put("aud", JsonArray.fromElements(List.of(JsonString.fromValue("a"), JsonString.fromValue("b"))))
				.put("scale", JsonNumber.fromValue(1L))
				.putNull("nonce")
				.build();
		String json = object.toJson();
		String expected = "{\"iss\":\"https://issuer.example\",\"exp\":1800000000,\"ratio\":0.50,\"active\":true,"
				+ "\"aud\":[\"a\",\"b\"],\"scale\":1,\"nonce\":null}";

		require(expected.equals(json), "JsonObject.toJson() wrote " + json);
		require(object.find("iss").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).equals(Optional.of("https://issuer.example")), "findString(iss)");
		require(object.find("exp").map(com.revetsec.json.JsonNumber.class::cast).flatMap(com.revetsec.json.JsonNumber::getLongValueExact).equals(Optional.of(1_800_000_000L)), "findLong(exp)");
		require(object.find("active").map(com.revetsec.json.JsonBoolean.class::cast).map(com.revetsec.json.JsonBoolean::getValue).equals(Optional.of(Boolean.TRUE)), "findBoolean(active)");
		require(object.find("aud").map(com.revetsec.json.JsonArray.class::cast).map(array -> array.getElements().stream().map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).toList()).equals(Optional.of(List.of("a", "b"))), "findStringList(aud)");
		require(object.find("missing").isEmpty(), "find(missing)");
		require(JsonNull.defaultInstance().equals(object.getMembers().get("nonce")), "JsonNull.defaultInstance()");
		require(JsonNumber.fromValue(new BigDecimal("1.0")).equals(JsonNumber.fromValue(1L)), "JsonNumber equality");
		require(JsonBoolean.fromValue(Boolean.FALSE).equals(JsonBoolean.falseInstance()), "JsonBoolean.fromValue(false)");
		require(JsonObject.emptyInstance().toJson().equals("{}") && JsonArray.emptyInstance().toJson().equals("[]"),
				"empty instances");

		JsonValue ratio = object.getMembers().get("ratio");
		require(ratio instanceof JsonNumber && ((JsonNumber) ratio).getLongValueExact().isEmpty(), "0.50 is not a long");
		require(!object.toString().contains("issuer.example"), "JsonObject.toString() must be redacted");

		calledApi.add("com.revetsec.json");
		return json;
	}

	/**
	 * Seals and opens a value with a fresh random key, and checks that a value sealed for one context fails to open
	 * for another with {@link InvalidSealedStateException}.
	 */
	private static void exerciseResultTypes() {
		Class<?>[] types = {StateUnsealResult.class, StateUnsealResult.Succeeded.class, StateUnsealResult.Rejected.class,
				JwtValidationResult.class, JwtValidationResult.Succeeded.class, JwtValidationResult.Rejected.class,
				BearerTokenResult.class, BearerTokenResult.Absent.class, BearerTokenResult.Present.class, BearerTokenResult.Malformed.class,
				AuthorizationCompletionResult.class, AuthorizationCompletionResult.Succeeded.class, AuthorizationCompletionResult.Denied.class,
				AuthorizationCompletionResult.Rejected.class, AuthorizationCompletionResult.Failed.class,
				OidcAuthenticationResult.class, OidcAuthenticationResult.Succeeded.class,
				OidcAuthenticationResult.Denied.class, OidcAuthenticationResult.RejectedAuthorization.class,
				OidcAuthenticationResult.RejectedIdToken.class, OidcAuthenticationResult.Failed.class};
		require(types.length == 21, "all result declarations compile without annotation JARs");
	}

	private static @NonNull PendingAuthorizationStore unavailablePendingStore() {
		return new PendingAuthorizationStore() {
			@Override
			public com.revetsec.oauth.@NonNull PendingAuthorizationSaveResult save(@NonNull String browserBinding,
                    @NonNull String state, @NonNull String opaqueRecord, @NonNull Instant expiresAt,
                    @NonNull Duration remaining) {
                return com.revetsec.oauth.PendingAuthorizationSaveResult.UNAVAILABLE;
            }

			@Override
			public @NonNull Optional<@NonNull String> consume(@NonNull String browserBinding, @NonNull String state,
					@NonNull Duration remaining) {
				throw new IllegalStateException("test store unavailable");
			}
		};
	}

	private static void exerciseStateSealer(@NonNull String plaintext, @NonNull List<@NonNull String> calledApi) {
		byte[] keyBytes = new byte[32];
		new SecureRandom().nextBytes(keyBytes);
		SealingKey key = SealingKey.fromBase64("consumer-1", Base64.getEncoder().encodeToString(keyBytes));
		StateSealer.Builder builder = StateSealer.withActiveKey(key);
		StateSealer sealer = builder.clock(Clock.systemUTC()).maximumSealedLength(4_096).build();
		String sealed = sealer.seal(plaintext, SEALING_CONTEXT, Duration.ofMinutes(5));

		StateUnsealResult opened = sealer.unsealResult(sealed, SEALING_CONTEXT);
		require(opened instanceof StateUnsealResult.Succeeded && ((StateUnsealResult.Succeeded) opened).getValue().equals(plaintext),
				"result opening authenticates plaintext");
		require(sealer.unsealResult(sealed, "another-context") instanceof StateUnsealResult.Rejected,
				"result opening rejects another context");
		require(key.getKeyId().equals("consumer-1")
				&& !key.toString().contains(Base64.getEncoder().encodeToString(keyBytes)),
				"SealingKey must render its key ID but never its key");

		require(DpopKey.fromSealedFormResult(sealed, sealer, SEALING_CONTEXT) instanceof DpopKeyParseResult.Rejected,
				"generic state cannot become a proof key");
		var client = OAuthClient.withAuthorizationServerMetadata(AuthorizationServerMetadata.withIssuer(ISSUER)
				.authorizationEndpoint(URI.create(ISSUER + "/authorize")).tokenEndpoint(URI.create(ISSUER + "/token")).build())
				.clientId("app").clientAuthentication(ClientAuthentication.noneInstance()).requireDpop(true).dpopKeySealer(sealer).build();
		var store = new DelegatedRefreshStore() {
			@Override public @NonNull ReadResult read(@NonNull String family, @NonNull Duration remaining) {
				return family.equals("missing") ? ReadResult.missingInstance() : ReadResult.closedInstance();
			}
			@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
				throw new AssertionError("A missing or closed family cannot be recreated");
			}
		};
		var coordinator = DelegatedRefreshCoordinator.withOAuthClient(client).policyId("one").stateSealer(sealer)
				.store(store).requestOptions(TokenRequestOptions.builder().allowDpopUpgrade(true).allowDpopUpgrade(null).build()).build();
		for (String family : List.of("missing", "closed"))
			require(coordinator.getAccessTokenResult(family, 0L, Duration.ofSeconds(2))
					instanceof DelegatedRefreshResult.ReauthenticationRequired, "no usable family");
		calledApi.add("StateSealer");
	}

	/**
	 * Asks both outbound URI policies about DNS names, a private address and a literal cloud metadata address.
	 */
	private static void exerciseOutboundUriPolicy(@NonNull List<@NonNull String> calledApi) {
		OutboundUriPolicy policy = OutboundUriPolicy.defaultInstance();

		require(policy.permits(URI.create("https://issuer.example/.well-known/openid-configuration")),
				"the default policy permits an https DNS name");
		require(!policy.permits(URI.create("https://169.254.169.254/latest/meta-data/")),
				"the default policy rejects the link-local metadata address");
		require(policy.permits(URI.create("https://10.0.0.1/jwks")), "the default policy permits a private address");

		OutboundUriPolicy publicAddressesOnly = OutboundUriPolicy.publicAddressesOnlyInstance();

		require(publicAddressesOnly.permits(URI.create("https://login.example.com/.well-known/openid-configuration")),
				"the public-addresses-only policy permits a public DNS name");
		require(!publicAddressesOnly.permits(URI.create("https://10.0.0.1/jwks"))
						&& !publicAddressesOnly.permits(URI.create("https://issuer.example/jwks"))
						&& !publicAddressesOnly.permits(URI.create("https://169.254.169.254/latest/meta-data/")),
				"the public-addresses-only policy rejects private addresses, special-use names and metadata addresses");

		calledApi.add("OutboundUriPolicy");
	}

	/**
	 * Validates a JWT that this method signs with a fresh RSA key, against a JSON Web Key Set it writes; checks that
	 * forged, unsigned, malformed and unsupported tokens fail with their documented exception and reason, and that the
	 * observer sees each outcome; and builds a remote key source and a validator over it, which do no I/O.
	 */
	private static void exerciseJose(@NonNull List<@NonNull String> calledApi) throws Exception {
		require(JwsAlgorithm.findByWireValue("RS256").equals(Optional.of(JwsAlgorithm.RS256))
						&& JwsAlgorithm.findByWireValue("rs256").isEmpty() && JwsAlgorithm.findByWireValue("none").isEmpty()
						&& JwsAlgorithm.EDDSA.getWireValue().equals("EdDSA"),
				"JwsAlgorithm lookup is exact and has no none");

		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2_048);
		KeyPair keyPair = generator.generateKeyPair();
		RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
		String modulus = BASE64URL.encodeToString(unsignedBytes(publicKey.getModulus()));
		String exponent = BASE64URL.encodeToString(unsignedBytes(publicKey.getPublicExponent()));
		String signingKey = "{\"kty\":\"RSA\",\"kid\":\"" + KEY_ID + "\",\"use\":\"sig\",\"alg\":\"RS256\",\"n\":\""
				+ modulus + "\",\"e\":\"" + exponent + "\"}";
		// The same key published for encryption: a key set skips it, and never uses its public half to verify.
		String encryptionKey = "{\"kty\":\"RSA\",\"kid\":\"consumer-key-2\",\"use\":\"enc\",\"n\":\"" + modulus
				+ "\",\"e\":\"" + exponent + "\"}";
		Jwks keySet = parsedJwks(Jwks.fromJsonResult("{\"keys\":[" + signingKey + "," + encryptionKey + "]}"));

		require(keySet.getKeys().size() == 1, "the encryption key is skipped");
		require(keySet.equals(parsedJwks(Jwks.fromJsonResult("{\"keys\":[" + signingKey + "]}"))), "key sets compare by value");

		Jwk key = keySet.getKeys().get(0);
		String thumbprintInput = "{\"e\":\"" + exponent + "\",\"kty\":\"RSA\",\"n\":\"" + modulus + "\"}";
		String thumbprint = BASE64URL.encodeToString(MessageDigest.getInstance("SHA-256")
				.digest(thumbprintInput.getBytes(StandardCharsets.UTF_8)));

		require(key.getKeyType().equals("RSA") && key.getKeyId().equals(Optional.of(KEY_ID))
						&& key.getAlgorithm().equals(Optional.of(JwsAlgorithm.RS256)) && key.getUse().equals(Optional.of("sig"))
						&& key.getCurve().isEmpty() && key.getThumbprintSha256().equals(thumbprint),
				"Jwk exposes its public facts and its RFC 7638 thumbprint");
		require(!key.toString().contains(modulus), "Jwk.toString() must not show the modulus");

		JwksSource source = StaticJwksSource.fromJwks(keySet);
		require(source instanceof StaticJwksSource
						&& ((StaticJwksSource) source).getJwks().equals(keySet),
				"StaticJwksSource holds the key set");

		boolean refusedEmptySource = false;

		try {
			StaticJwksSource.fromJwks(parsedJwks(Jwks.fromJsonResult("{\"keys\":[" + encryptionKey + "]}")));
		} catch (IllegalArgumentException e) {
			refusedEmptySource = true;
		}

		require(refusedEmptySource, "a static source with no usable key is refused");

		RecordingJoseObserver observer = new RecordingJoseObserver();
		JwtValidator.Builder builder = JwtValidator.withIssuer(ISSUER);
		JwtValidator validator = builder
				.jwksSource(source)
				.expectedAudiences(Set.of(AUDIENCE))
				.clock(Clock.fixed(NOW, ZoneOffset.UTC))
				.observer(observer)
				.build();

		String header = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + KEY_ID + "\"}";
		String claims = "{\"iss\":\"" + ISSUER + "\",\"sub\":\"user-1\",\"aud\":\"" + AUDIENCE + "\",\"iat\":"
				+ NOW.getEpochSecond() + ",\"exp\":" + (NOW.getEpochSecond() + 300) + ",\"scope\":\"openid\"}";
		String token = signRs256(header, claims, keyPair);
		exerciseSigner(keyPair, claims);
		exerciseTypedSigner(keyPair, source);

        String accessClaims=claims.substring(0,claims.length()-1)+",\"client_id\":\"app\",\"jti\":\"id\"}";
        String accessCompact=signRs256(header.replace("JWT","at+jwt"),accessClaims,keyPair);
        JwtAccessTokenValidator.Builder accessBuilder=JwtAccessTokenValidator.withIssuer(ISSUER).expectedAudiences(Set.of(AUDIENCE)).jwksSource(source).clock(Clock.fixed(NOW,ZoneOffset.UTC)).observer(AccessTokenObserver.disabledInstance());
        AccessTokenValidator access=accessBuilder.build();((JwtAccessTokenValidator)access).warmUp();
        DpopAccessTokenValidator dpop=DpopAccessTokenValidator.withAccessTokenValidator(access).publicBaseUri(URI.create("https://api.example.com")).replayCache(InMemoryDpopReplayCache.fromLimit(16)).build();
        require(dpop.validateResult("GET","/items",List.of(),List.of())instanceof DpopAccessTokenResult.NotPresented,"DPoP request without a credential");
        require(DpopChallenge.withAlgorithms(dpop.getAllowedAlgorithms()).error(DpopError.INVALID_DPOP_PROOF).build().getHeaderValue().startsWith("DPoP "),"DPoP challenge");
        AccessTokenValidationResult accessResult=access.validateResult(parsedBearer(BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer "+accessCompact))));
        require(accessResult instanceof AccessTokenValidationResult.Succeeded,"packaged access-token validation");VerifiedAccessToken proof=((AccessTokenValidationResult.Succeeded)accessResult).getAccessToken();
        require(proof.getIssuer().equals(ISSUER)&&proof.getSubject().equals(Optional.of("user-1"))&&proof.getClientId().equals(Optional.of("app"))&&proof.getScopes().equals(Set.of("openid"))&&proof.getAudiences().equals(List.of(AUDIENCE))&&proof.getExpiresAt().isPresent()&&proof.getClaims().find("jti").map(com.revetsec.json.JsonString.class::cast).map(com.revetsec.json.JsonString::getValue).equals(Optional.of("id")),"checked access-token getters");
        AccessTokenValidationResult bad=access.validateResult(parsedBearer(BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer malformed"))));require(bad instanceof AccessTokenValidationResult.Rejected&&((AccessTokenValidationResult.Rejected)bad).getReason()==AccessTokenValidationException.Reason.JWT_REJECTED&&((AccessTokenValidationResult.Rejected)bad).getJoseReason().isPresent()&&((AccessTokenValidationResult.Rejected)bad).getBearerError()==BearerError.INVALID_TOKEN,"packaged access-token rejection");
        OAuthClient confidential=OAuthClient.withAuthorizationServerMetadata(AuthorizationServerMetadata.withIssuer(ISSUER).authorizationEndpoint(URI.create(ISSUER+"/authorize")).tokenEndpoint(URI.create(ISSUER+"/token")).introspectionEndpoint(URI.create(ISSUER+"/inspect")).jwksUri(URI.create(ISSUER+"/keys")).introspectionEndpointAuthMethodsSupported(Set.of("client_secret_basic")).build()).clientId("app").clientAuthentication(ClientAuthentication.fromClientSecretBasic("TEST-ONLY-secret")).build();
        TokenIntrospectionClient.Builder introspectionBuilder=TokenIntrospectionClient.withOAuthClient(confidential).expectedAudiences(Set.of(AUDIENCE));TokenIntrospectionClient introspection=introspectionBuilder.build();introspection.warmUp();
        for(Class<?> type:List.of(AccessTokenValidator.class,JwtAccessTokenValidator.class,JwtAccessTokenValidator.Builder.class,TokenIntrospectionClient.class,TokenIntrospectionClient.Builder.class,VerifiedAccessToken.class,AccessTokenObserver.class,AccessTokenCompatibilityMode.class,AccessTokenValidationResult.class,AccessTokenValidationResult.Succeeded.class,AccessTokenValidationResult.Rejected.class))require(type.getName().startsWith("com.revetsec.oauth."),"packaged resource type "+type.getName());
		JwtValidationResult validated = validator.validateResult(token);
		require(validated instanceof JwtValidationResult.Succeeded, "the signed fixture validates");
		Jwt jwt = ((JwtValidationResult.Succeeded) validated).getJwt();
		JwtClaims jwtClaims = jwt.getClaims();

		require(jwt.getAlgorithm() == JwsAlgorithm.RS256 && jwt.getKeyId().equals(Optional.of(KEY_ID))
						&& jwt.getType().equals(Optional.of("JWT")) && jwt.toCompactSerialization().equals(token),
				"Jwt exposes its header facts and the token as received");
		require(jwtClaims.getIssuer().equals(Optional.of(ISSUER)) && jwtClaims.getSubject().equals(Optional.of("user-1"))
						&& jwtClaims.getAudiences().equals(List.of(AUDIENCE))
						&& jwtClaims.getExpiresAt().equals(Optional.of(NOW.plusSeconds(300)))
						&& jwtClaims.getClaim("scope").equals(Optional.of(JsonString.fromValue("openid"))),
				"JwtClaims exposes the validated claims");
		require(!jwt.toString().contains(token.substring(0, 20)) && !jwtClaims.toString().contains("user-1"),
				"Jwt and JwtClaims render neither the token nor a claim");
		require(observer.validated.equals(List.of(JwsAlgorithm.RS256)), "the observer saw the validation");


		// The signed payload swapped for another subject's: the signature no longer matches.
		String forgedClaims = claims.replace("\"sub\":\"user-1\"", "\"sub\":\"admin\"");
		String[] segments = token.split("\\.");
		String forged = segments[0] + "." + base64Url(forgedClaims) + "." + segments[2];
		JwtValidationResult.Rejected forgery = refusal(validator, forged);
		require(forgery.getReason() == JoseException.Reason.SIGNATURE_MISMATCH,
				"a forged token fails with SIGNATURE_MISMATCH");

		JwtValidationResult.Rejected unsigned = refusal(validator, base64Url("{\"alg\":\"none\"}") + "." + base64Url(claims) + ".");
		require(unsigned.getReason() == JoseException.Reason.ALGORITHM_NOT_ALLOWED,
				"an unsigned token fails with ALGORITHM_NOT_ALLOWED");

		JwtValidationResult.Rejected malformed = refusal(validator, "not-a-token");
		require(malformed.getReason() == JoseException.Reason.TOKEN_SYNTAX,
				"a malformed token fails with TOKEN_SYNTAX");

		JwtValidationResult.Rejected encrypted = refusal(validator, "a.b.c.d.e");
		require(encrypted.getReason() == JoseException.Reason.ENCRYPTED_TOKEN,
				"an encrypted token fails with ENCRYPTED_TOKEN");

		JwtValidator otherIssuer = JwtValidator.withIssuer("https://login.example.com/tenant-2")
				.jwksSource(source)
				.acceptAnyAudience(Boolean.TRUE)
				.clock(Clock.fixed(NOW, ZoneOffset.UTC))
				.observer(JoseObserver.disabledInstance())
				.build();
		require(refusal(otherIssuer, token).getReason() == JoseException.Reason.ISSUER_MISMATCH,
				"a token from another issuer fails with ISSUER_MISMATCH");

		require(observer.failures.stream().map(failure -> ((JoseException) failure).getReason()).toList()
				.equals(List.of(forgery.getReason(), unsigned.getReason(), malformed.getReason(), encrypted.getReason())),
				"the observer diagnostics match every sealed rejection reason");

		JwtValidationResult checked = validator.validateResult(token);
		require(checked instanceof JwtValidationResult.Succeeded && ((JwtValidationResult.Succeeded) checked).getJwt().toCompactSerialization().equals(token),
				"result validation exposes only a validated JWT");
		JwtValidationResult rejected = validator.validateResult("bad.jwt");
		require(rejected instanceof JwtValidationResult.Rejected && ((JwtValidationResult.Rejected) rejected).getReason() == JoseException.Reason.TOKEN_SYNTAX,
				"result validation rejects malformed input");

		var refusedKeySet = Jwks.fromJsonResult("{\"keys\":{}}");
		require(refusedKeySet instanceof com.revetsec.jose.JwksParseResult.Rejected
				&& ((com.revetsec.jose.JwksParseResult.Rejected) refusedKeySet).getReason() == JoseException.Reason.KEY_SET,
				"a key set document without a keys array has a fixed KEY_SET rejection");

		// A remote source and a validator over it do no I/O until a key is needed, so nothing here touches the network.
		URI jwksUri = URI.create("https://login.example.com/tenant-1/discovery/v2.0/keys?appid=packaged-consumer");
		RemoteJwksSource.Builder remoteBuilder = RemoteJwksSource.withUri(jwksUri);
		RemoteJwksSource remoteSource = remoteBuilder
				.outboundUriPolicy(OutboundUriPolicy.publicAddressesOnlyInstance())
				.requestTimeout(Duration.ofSeconds(5))
				.unknownKeyRefreshCooldown(Duration.ofSeconds(30))
				.maximumStaleness(Duration.ofHours(1))
				.observer(observer)
				.build();
		JwtValidator remoteValidator = JwtValidator.withIssuer(ISSUER)
				.jwksSource(remoteSource)
				.expectedAudiences(Set.of(AUDIENCE))
				.build();

		require(remoteSource.getUri().equals(jwksUri) && !remoteSource.toString().contains("appid")
						&& !remoteValidator.toString().contains("appid"),
				"RemoteJwksSource keeps its URI and renders it without the query");
		require(refusesToBuild(URI.create("https://169.254.169.254/keys"))
						&& refusesToBuild(URI.create("http://login.example.com/keys"))
						&& refusesToBuild(URI.create("https://login.example.com/keys#fragment")),
				"RemoteJwksSource refuses a metadata address, plain http and a fragment at build()");
		require(observer.unexpected.isEmpty(), "no key set was fetched or skipped: " + observer.unexpected);

		calledApi.add("com.revetsec.jose");
	}

	/** Builds a static OAuth client and begins a PKCE flow without contacting an authorization server. */
	private static void exerciseOAuth(@NonNull List<@NonNull String> calledApi) {
		exerciseResourceServerProtocols();
		AuthorizationServerMetadata.Builder metadataBuilder = AuthorizationServerMetadata.withIssuer(ISSUER);
		URI parEndpoint = URI.create(ISSUER + "/par");
		AuthorizationServerMetadata metadata = metadataBuilder.pushedAuthorizationRequestEndpoint(parEndpoint)
				.requirePushedAuthorizationRequests(false)
				.authorizationEndpoint(URI.create(ISSUER + "/authorize"))
				.tokenEndpoint(URI.create(ISSUER + "/token")).build();
		ClientAuthentication authentication = ClientAuthentication.fromClientSecretBasic("consumer-secret",
				ClientSecretBasicEncoding.FORM_URLENCODED);
		OAuthClient.Builder clientBuilder = OAuthClient.withAuthorizationServerMetadata(metadata);
		require(metadata.getPushedAuthorizationRequestEndpoint().equals(Optional.of(parEndpoint))
				&& !metadata.isPushedAuthorizationRequestsRequired(), "OAuth metadata exposes optional PAR");
		OAuthClient client = clientBuilder.requirePushedAuthorizationRequests(false).clientId("packaged-consumer").clientAuthentication(authentication)
				.redirectUri(URI.create("https://consumer.example/callback"))
				.issuerParameterPolicy(IssuerParameterPolicy.METADATA_DRIVEN).observer(OAuthObserver.disabledInstance())
				.build();
		AuthorizationRequestOptions.Builder requestBuilder = AuthorizationRequestOptions.builder();
		AuthorizationRequestOptions options = requestBuilder.scopes(Set.of("read"))
				.responseMode(AuthorizationRequestOptions.ResponseMode.QUERY).build();
		AuthorizationStartResult started = client.beginAuthorizationResult(options);
		require(started instanceof AuthorizationStartResult.Prepared, "OAuth start prepared");
		AuthorizationRedirect redirect = ((AuthorizationStartResult.Prepared) started).getRedirect();
		PendingAuthorization pending = redirect.getPendingAuthorization();
		require(redirect.getAuthorizationUri().getRawQuery().contains("code_challenge_method=S256")
				&& redirect.getRemainingPushedRequestUriLifetime().isEmpty()
				&& pending.getIssuer().equals(ISSUER) && pending.getRequestedScopes().equals(Set.of("read"))
				&& !redirect.toString().contains("code_challenge"), "OAuth begin uses PKCE and redacts pending state");
		AuthorizationResponse response = parsedCallback(AuthorizationResponse.fromQueryStringResult("code=example&state=opaque"));
		require(response.getCode().equals(Optional.of("example")), "OAuth callback parser exposes the code");
		TokenRequestOptions.Builder tokenBuilder = TokenRequestOptions.builder();
		TokenRequestOptions tokenOptions = tokenBuilder.scopes(Set.of("read")).build();
		require(tokenOptions.getScopes().equals(Optional.of(Set.of("read"))), "OAuth token scope override");
		ClientCredentialsTokenSource.Builder sourceBuilder = ClientCredentialsTokenSource.withClient(client);
		ClientCredentialsTokenSource source = sourceBuilder.build();
		InMemoryPendingAuthorizationStore.Builder storeBuilder = InMemoryPendingAuthorizationStore.builder();
		PendingAuthorizationStore store = storeBuilder.build();
		AuthorizationCompletionResult outcome = client.completeAuthorizationResult(response,
				PendingAuthorizationSource.fromStore(store, BROWSER_BINDING), URI.create("https://consumer.example/callback"));
		require(outcome instanceof AuthorizationCompletionResult.Rejected
				&& ((AuthorizationCompletionResult.Rejected) outcome).getReason() == OAuthException.Reason.PENDING_AUTHORIZATION_NOT_FOUND,
				"callback result rejects missing state without network I/O");
		AuthorizationCompletionResult unavailable = client.completeAuthorizationResult(response,
				PendingAuthorizationSource.fromStore(unavailablePendingStore(), BROWSER_BINDING),
				URI.create("https://consumer.example/callback"));
		require(unavailable instanceof AuthorizationCompletionResult.Failed
				&& ((AuthorizationCompletionResult.Failed) unavailable).getReason() == OAuthException.Reason.PENDING_AUTHORIZATION_STORE_UNAVAILABLE,
				"callback result reports pending-store failure without network I/O");
		require(source != null && store != null, "OAuth client-side sources build without I/O");

		// Compiling against every exported type also checks signatures that this offline smoke cannot instantiate.
		Class<?>[] exported = {AccessToken.class, AuthorizationErrorException.class, AuthorizationRedirect.class,
				AuthorizationRequestOptions.class, AuthorizationRequestOptions.ResponseMode.class,
				AuthorizationRequestOptions.Builder.class, AuthorizationResponse.class, AuthorizationServerMetadata.class,
				AuthorizationServerMetadata.Builder.class, ClientAuthentication.class, ClientAuthentication.PrivateKeyJwtBuilder.class,
				ClientAssertionAudience.class, ClientAssertionKeyProvider.class, ClientAssertionSigningKey.class,
				ClientAssertionSigningKey.Builder.class, OAuthConfigurationException.class,
				ClientCredentialsTokenSource.class, ClientCredentialsTokenSource.Builder.class,
				ClientSecretBasicEncoding.class, InMemoryPendingAuthorizationStore.class,
				InMemoryPendingAuthorizationStore.Builder.class, IssuerParameterPolicy.class, OAuthClient.class,
				OAuthClient.Builder.class, OAuthEndpoint.class, OAuthErrorResponseException.class,
				OAuthException.class, OAuthException.Reason.class, OAuthObserver.class, OAuthResponseException.class,
				BearerToken.class, BearerTokenResult.class, BearerTokenResult.Absent.class, BearerTokenResult.Present.class, BearerTokenResult.Malformed.class,
				AuthorizationCompletionResult.class, AuthorizationCompletionResult.Succeeded.class, AuthorizationCompletionResult.Denied.class,
				AuthorizationCompletionResult.Rejected.class, AuthorizationCompletionResult.Failed.class,
				BearerError.class, BearerChallenge.class, BearerChallenge.Builder.class,
				ProtectedResourceMetadata.class, ProtectedResourceMetadata.Builder.class,
				AccessTokenValidationException.class, AccessTokenValidationException.Reason.class,
				OAuthTransportException.class, OAuthValidationException.class, PendingAuthorization.class,
				PendingAuthorizationSource.class, PendingAuthorizationStore.class, PendingAuthorizationStoreException.class,
				RefreshToken.class, TokenRequestOptions.class, TokenRequestOptions.Builder.class, TokenResponse.class,
				TokenTypeHint.class};
		require(exported.length == 58, "all OAuth exported types compile from the packaged JAR");
		calledApi.add("com.revetsec.oauth");
	}

	/** Exercises the pure resource protocol surface and raw callback envelope without annotation JARs or I/O. */
	private static void exerciseResourceServerProtocols() {
		require(BearerToken.fromAuthorizationHeaderValuesResult(List.of()) instanceof BearerTokenResult.Absent,
				"result parsing distinguishes absence");
		BearerTokenResult parsed = BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer TEST-ONLY-credential"), 8192);
		require(parsed instanceof BearerTokenResult.Present && ((BearerTokenResult.Present) parsed).getToken() != null,
				"result parsing returns an unverified bearer");
		require(BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer a", "Bearer a")) instanceof BearerTokenResult.Malformed,
				"result parsing rejects duplicate headers");
		BearerToken credential = parsedBearer(BearerToken.fromAuthorizationHeaderValuesResult(List.of("bEaReR a._~+/=="), 8192));
		require(!credential.toString().contains("a._~+/=="), "parsed bearer diagnostic is redacted");
		require(BearerToken.fromAuthorizationHeaderValuesResult(List.of()) instanceof BearerTokenResult.Absent, "missing bearer remains absent");
		require(BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer a", "Bearer a"))
				instanceof BearerTokenResult.Malformed, "duplicate bearer headers are a malformed result");

		URI resource = URI.create("https://rs.example/mcp/?q=%2F");
		ProtectedResourceMetadata.Builder metadataBuilder = ProtectedResourceMetadata.withResource(resource);
		ProtectedResourceMetadata metadata = metadataBuilder.authorizationServers(List.of("https://as.example"))
				.scopesSupported(List.of("read", "write", "read")).allowInsecureLoopback(null).build();
		require(metadata.getResource().toString().equals(resource.toString())
				&& metadata.getWellKnownUri().toString().equals("https://rs.example/.well-known/oauth-protected-resource/mcp?q=%2F")
				&& metadata.getAuthorizationServers().equals(List.of("https://as.example"))
				&& metadata.getScopesSupported().equals(List.of("read", "write"))
				&& metadata.toJson().contains("\"bearer_methods_supported\":[\"header\"]"), "protected-resource metadata");
		BearerChallenge.Builder challengeBuilder = BearerChallenge.builder();
		BearerChallenge challenge = challengeBuilder.realm("api").error(null).errorDescription(null)
				.scopes(List.of("read")).resourceMetadata(metadata.getWellKnownUri()).maximumHeaderLength(null)
				.allowInsecureLoopback(null).build();
		require(challenge.getHeaderValue().startsWith("Bearer realm=\"api\", scope=\"read\"")
				&& !challenge.getHeaderValue().contains("error="), "initial bearer challenge omits error");
		require(BearerError.INVALID_TOKEN.getStatusCode() == 401 && BearerError.INVALID_TOKEN.getWireValue().equals("invalid_token")
				&& BearerError.INSUFFICIENT_SCOPE.getStatusCode() == 403, "bearer error mappings");
		AuthorizationResponse response = parsedCallback(AuthorizationResponse.fromFormBodyResult("state=abc&code=a%2Bb".getBytes(StandardCharsets.UTF_8),
				List.of("application/x-www-form-urlencoded; charset=utf-8"), "tracking=1"));
		require(response.getCode().equals(Optional.of("a+b")), "raw callback Content-Type envelope");
	}

	/** Exercises OIDC configuration, pending requests and reference storage without contacting a provider. */
	private static void exerciseOidc(@NonNull List<@NonNull String> calledApi) throws Exception {
		OidcProviderMetadata.Builder metadataBuilder = OidcProviderMetadata.withIssuer(ISSUER);
		URI parEndpoint = URI.create(ISSUER + "/par");
		OidcProviderMetadata metadata = metadataBuilder.promptValuesSupported(Set.of("create", "login"))
				.pushedAuthorizationRequestEndpoint(parEndpoint)
				.requirePushedAuthorizationRequests(false).authorizationEndpoint(URI.create(ISSUER + "/authorize"))
				.tokenEndpoint(URI.create(ISSUER + "/token")).jwksUri(URI.create(ISSUER + "/keys"))
				.userInfoEndpoint(URI.create(ISSUER + "/userinfo")).userInfoSigningAlgValuesSupported(Set.of("RS256")).build();
		OidcObserver observer = OidcObserver.disabledInstance();
		OidcClient.Builder clientBuilder = OidcClient.withProviderMetadata(metadata);
		require(metadata.getPushedAuthorizationRequestEndpoint().equals(Optional.of(parEndpoint))
				&& !metadata.isPushedAuthorizationRequestsRequired(), "OIDC metadata exposes optional PAR");
		OidcClient client = clientBuilder.requireBackChannelLogoutSessionId(true).requirePushedAuthorizationRequests(false).clientId(AUDIENCE).redirectUri(URI.create("https://consumer.example/callback"))
				.clock(Clock.fixed(NOW, ZoneOffset.UTC)).issuerPolicy(OidcIssuerPolicy.exactInstance()).issuerPolicy(null)
				.compatibility(Set.of()).observer(observer).userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).build();
		require(metadata.getAdvertisedIssuer().equals(ISSUER), "explicit OIDC advertised issuer");
		OidcIssuerPolicy entra = OidcIssuerPolicy.fromMicrosoftEntraMultiTenant(tenant -> { throw new AssertionError("build or parser called tenant policy"); });
		String common = "https://login.microsoftonline.com/common/v2.0";
		String template = "https://login.microsoftonline.com/{tenantid}/v2.0";
		String discovery = JsonObject.builder().put("issuer", template)
				.put("authorization_endpoint", common + "/authorize").put("token_endpoint", common + "/token")
				.put("jwks_uri", common + "/keys").put("response_types_supported", JsonArray.fromElements(List.of(JsonString.fromValue("code"))))
				.put("subject_types_supported", JsonArray.fromElements(List.of(JsonString.fromValue("public"))))
				.put("id_token_signing_alg_values_supported", JsonArray.fromElements(List.of(JsonString.fromValue("RS256")))).build().toJson();
		OidcProviderMetadata selected = parsedOidcMetadata(OidcProviderMetadata.fromJsonResult(common, discovery, entra));
		require(selected.getIssuer().equals(common) && selected.getAdvertisedIssuer().equals(template), "Entra configured and advertised issuers remain distinct");
		OidcClient selectedClient = OidcClient.withProviderMetadata(selected).issuerPolicy(entra).clientId(AUDIENCE)
				.redirectUri(URI.create("https://consumer.example/callback")).build();
		require(selectedClient.toString().contains("<redacted>") && entra.toString().contains("<redacted>"), "Entra configuration builds locally and redacts predicate");
		observer.didEnableMicrosoftEntraMultiTenant(); observer.didUseMicrosoftEntraMultiTenant();
		OidcAuthenticationOptions.Builder optionsBuilder = OidcAuthenticationOptions.builder();
		require(metadata.getPromptValuesSupported().orElseThrow().contains("create"), "signup prompt advertised");
		OidcAuthenticationOptions options = optionsBuilder.prompt("create").scopes(Set.of("email")).maxAge(Duration.ZERO)
				.responseMode(AuthorizationRequestOptions.ResponseMode.FORM_POST).build();
		AuthorizationStartResult started = client.beginAuthenticationResult(options);
		require(started instanceof AuthorizationStartResult.Prepared, "OIDC signup prepared");
		AuthorizationRedirect redirect = ((AuthorizationStartResult.Prepared) started).getRedirect();
		require(redirect.getAuthorizationUri().getRawQuery().contains("prompt=create"), "signup prompt reaches provider");
		require(redirect.getPendingAuthorization().getRequestedScopes().equals(Set.of("openid", "email"))
				&& redirect.getAuthorizationUri().getRawQuery().contains("response_mode=form_post")
				&& redirect.getAuthorizationUri().getRawQuery().contains("max_age=0"), "OIDC begin binds options and adds openid");
		require(metadata.getUserInfoSigningAlgValuesSupported().equals(Optional.of(Set.of("RS256"))), "OIDC UserInfo capabilities");

		JsonObject original = JsonObject.builder().put("iss", ISSUER).put("sub", "consumer-session")
				.put("aud", AUDIENCE).put("iat", NOW.getEpochSecond()).put("sid", "consumer-sid").build();
		String nonceDigest = BASE64URL.encodeToString(MessageDigest.getInstance("SHA-256").digest("TEST-ONLY-nonce".getBytes(StandardCharsets.UTF_8)));
		String legacyStorage = JsonObject.builder().put("v", 1L).put("client_id", AUDIENCE).put("claims", original)
				.put("nonce_digest", nonceDigest).build().toJson();
		require(OidcSessionReference.fromSerializedFormResult(legacyStorage)
				instanceof com.revetsec.oidc.OidcSessionReferenceParseResult.Rejected, "version-1 references are not silently upgraded");
		String storage = JsonObject.builder().put("v", 2L).put("client_id", AUDIENCE).put("claims", original)
				.put("nonce_digest", nonceDigest).put("required_acr_values", JsonArray.emptyInstance()).build().toJson();
		String deviceStorage = JsonObject.builder().put("v", 3L).put("client_id", AUDIENCE).put("claims", original)
				.put("required_acr_values", JsonArray.emptyInstance()).build().toJson();
		require(parsedOidcReference(OidcSessionReference.fromSerializedFormResult(deviceStorage)).toSerializedForm().equals(deviceStorage),
				"nonce-free device session reference storage round trip");
		OidcSessionReference reference = parsedOidcReference(OidcSessionReference.fromSerializedFormResult(storage));
		byte[] keyBytes = new byte[32]; new SecureRandom().nextBytes(keyBytes);
		StateSealer sealer = StateSealer.withActiveKey(SealingKey.fromBase64("oidc-consumer", Base64.getEncoder().encodeToString(keyBytes)))
				.clock(Clock.fixed(NOW, ZoneOffset.UTC)).build(); Arrays.fill(keyBytes, (byte) 0);
		String sealed = reference.toSealedForm(sealer, "consumer-oidc-session", Duration.ofHours(1));
		OidcSessionReference opened = parsedOidcReference(OidcSessionReference.fromSealedFormResult(sealed, sealer, "consumer-oidc-session"));
		require(opened.getSessionId().equals(Optional.of("consumer-sid")) && opened.toSerializedForm().equals(storage)
				&& !opened.toString().contains("consumer-session"), "OIDC reference storage round trip and redaction");
		var rejectedReference = OidcSessionReference.fromSerializedFormResult("{}");
		require(rejectedReference instanceof com.revetsec.oidc.OidcSessionReferenceParseResult.Rejected
				&& ((com.revetsec.oidc.OidcSessionReferenceParseResult.Rejected) rejectedReference).getReason()
				== OidcValidationException.Reason.SESSION_REFERENCE_INVALID,
				"OIDC reference parser rejects invalid storage with a fixed reason");

		OidcAuthenticationResult outcome = client.completeAuthenticationResult(parsedCallback(AuthorizationResponse.fromQueryStringResult("state=missing&code=example")),
				PendingAuthorizationSource.fromStore(InMemoryPendingAuthorizationStore.builder().clock(Clock.fixed(NOW, ZoneOffset.UTC)).build(), BROWSER_BINDING),
				URI.create("https://consumer.example/callback"));
		require(outcome instanceof OidcAuthenticationResult.RejectedAuthorization
				&& ((OidcAuthenticationResult.RejectedAuthorization) outcome).getReason() == OAuthException.Reason.PENDING_AUTHORIZATION_NOT_FOUND,
				"OIDC result rejects missing state before any token or identity release");
		OidcAuthenticationResult unavailable = client.completeAuthenticationResult(
				parsedCallback(AuthorizationResponse.fromQueryStringResult("state=missing&code=example")),
				PendingAuthorizationSource.fromStore(unavailablePendingStore(), BROWSER_BINDING),
				URI.create("https://consumer.example/callback"));
		require(unavailable instanceof OidcAuthenticationResult.Failed
				&& ((OidcAuthenticationResult.Failed) unavailable).getReason() == OAuthException.Reason.PENDING_AUTHORIZATION_STORE_UNAVAILABLE,
				"OIDC result reports pending-store failure before token or identity release");
		// Results require provider responses; class references still check their packaged annotation-free signatures.
		Class<?>[] exported = {OidcIssuerPolicy.class, IdToken.class, OidcAuthentication.class, OidcAuthenticationOptions.class,
				OidcAuthenticationOptions.Builder.class, OidcClient.class, OidcClient.Builder.class, OidcException.class,
				OidcObserver.class, OidcProviderMetadata.class, OidcProviderMetadata.Builder.class, OidcSessionReference.class,
				OidcUserInfo.class, OidcValidationException.class, OidcValidationException.Reason.class, OidcRefresh.class, OidcCompatibilityMode.class,
				OidcAuthenticationResult.class, OidcAuthenticationResult.Succeeded.class, OidcAuthenticationResult.Denied.class,
				OidcAuthenticationResult.RejectedAuthorization.class, OidcAuthenticationResult.RejectedIdToken.class,
				OidcAuthenticationResult.Failed.class};
		require(exported.length == 23, "all OIDC exported types compile from the packaged JAR");
		calledApi.add("com.revetsec.oidc");
	}

	private static JwtValidationResult.@NonNull Rejected refusal(@NonNull JwtValidator validator, @NonNull String token) {
		JwtValidationResult result = validator.validateResult(token);
		require(result instanceof JwtValidationResult.Rejected, "a token that must be refused was rejected");
		require(!result.toString().contains(token), "a rejection does not show the token");
		return (JwtValidationResult.Rejected) result;
	}

	private static boolean refusesToBuild(@NonNull URI jwksUri) {
		try {
			RemoteJwksSource.withUri(jwksUri).build();
		} catch (IllegalArgumentException e) {
			return true;
		}

		return false;
	}

	/** Exercises typed JWT issuance through the public JAR, then validates every emitted credential. */
	private static void exerciseTypedSigner(@NonNull KeyPair keyPair, @NonNull JwksSource source) {
		List<@NonNull String> audiences = new ArrayList<>(List.of(AUDIENCE));
		JwtClaimsSet.Builder claimsBuilder = JwtClaimsSet.builder()
				.issuer(ISSUER).subject("typed-user").audiences(audiences)
				.issuedAt(NOW).notBefore(NOW.minusSeconds(1)).expiresAt(NOW.plusSeconds(300))
				.jwtId("typed-jwt-id")
				.claim("role", "reader").claim("count", 3L).claim("ratio", new BigDecimal("1.25"))
				.claim("enabled", true).claim("context", JsonObject.builder().put("tenant", "example").build())
				.claimNull("nullable");
		audiences.clear();
		JwtClaimsSet claims = claimsBuilder.build();
		require(claims.getIssuer().equals(Optional.of(ISSUER))
				&& claims.getSubject().equals(Optional.of("typed-user"))
				&& claims.getAudiences().equals(List.of(AUDIENCE))
				&& claims.getIssuedAt().equals(Optional.of(NOW))
				&& claims.getNotBefore().equals(Optional.of(NOW.minusSeconds(1)))
				&& claims.getExpiresAt().equals(Optional.of(NOW.plusSeconds(300)))
				&& claims.getJwtId().equals(Optional.of("typed-jwt-id"))
				&& claims.getClaim("role").equals(Optional.of(JsonString.fromValue("reader")))
				&& claims.getClaim("nullable").equals(Optional.of(JsonNull.defaultInstance()))
				&& claims.getClaimNames().containsAll(Set.of("iss", "role", "nullable")),
				"outbound claims expose typed immutable values and preserve explicit JSON null");
		require(!claims.toString().contains("typed-user") && !claimsBuilder.toString().contains("reader"),
				"outbound claim renderings are redacted");
		JwsSigner signer = JwsSigner.fromRsaKeyPair(keyPair.getPrivate(), keyPair.getPublic(), JwsAlgorithm.RS256);
		require(JwtType.JWT.getWireValue().equals("JWT")
				&& JwtType.ACCESS_TOKEN.getWireValue().equals("at+jwt")
				&& JwtType.CLIENT_AUTHENTICATION.getWireValue().equals("client-authentication+jwt"),
				"typed JWT header wire values");
		for (JwtType type : JwtType.values()) {
			JwtSigningHeader defaultHeader = JwtSigningHeader.fromType(type);
			require(defaultHeader.getType() == type && defaultHeader.getKeyId().isEmpty()
					&& defaultHeader.getCertificateSha256Thumbprint().isEmpty(), "typed header convenience defaults");
			byte[] digest = new byte[32];
			digest[0] = 7;
			JwtSigningHeader.Builder headerBuilder = JwtSigningHeader.withType(type)
					.keyId(KEY_ID).certificateSha256Thumbprint(digest);
			JwtSigningHeader header = headerBuilder.build();
			digest[0] = 8;
			require(header.getType() == type && header.getKeyId().equals(Optional.of(KEY_ID))
					&& header.getCertificateSha256Thumbprint().orElseThrow()[0] == 7,
					"typed signing header snapshots its certificate digest");
			header.getCertificateSha256Thumbprint().orElseThrow()[0] = 9;
			require(header.getCertificateSha256Thumbprint().orElseThrow()[0] == 7
					&& !header.toString().contains(KEY_ID) && !headerBuilder.toString().contains(KEY_ID),
					"typed header getters copy mutable values and renderings are redacted");
			JwsSigner.Builder signingBuilder = signer.withHeaderAndClaims(header, claims)
					.remainingBudget(Duration.ZERO);
			require(!signingBuilder.toString().contains("typed-user") && !signingBuilder.toString().contains(KEY_ID),
					"creating a signing builder does no signing and its rendering is redacted");
			String defaultCredential = signer.fromHeaderAndClaims(defaultHeader, claims);
			String configuredCredential = signingBuilder.remainingBudget(null)
					.remainingBudget(Duration.ofSeconds(10)).build();
			JwtValidator validator = JwtValidator.withIssuer(ISSUER).jwksSource(source)
					.expectedAudiences(Set.of(AUDIENCE)).allowedTypes(Set.of(type.getWireValue())).typeRequired(true)
					.clock(Clock.fixed(NOW, ZoneOffset.UTC)).build();
			for (String credential : List.of(defaultCredential, configuredCredential)) {
				JwtValidationResult result = validator.validateResult(credential);
				require(result instanceof JwtValidationResult.Succeeded, "typed signer output validates");
				Jwt jwt = ((JwtValidationResult.Succeeded) result).getJwt();
				require(jwt.getAlgorithm() == JwsAlgorithm.RS256 && jwt.getType().equals(Optional.of(type.getWireValue()))
						&& jwt.getClaims().getSubject().equals(claims.getSubject())
						&& jwt.getClaims().getClaim("context").equals(claims.getClaim("context"))
						&& jwt.getClaims().getClaim("nullable").equals(claims.getClaim("nullable")),
						"typed claims and token type survive signing and validation");
				String payload = new String(Base64.getUrlDecoder().decode(credential.split("\\.")[1]), StandardCharsets.UTF_8);
				require(payload.equals(claims.toJsonObject().toJson()), "typed signer serializes the outbound JSON object");
			}
		}
	}

	/** Exercises all signer algorithms through the public JAR with an independent JCA verifier. */
	private static void exerciseSigner(@NonNull KeyPair keyPair, @NonNull String claims) throws Exception {
		for (JwsAlgorithm algorithm : List.of(JwsAlgorithm.PS256, JwsAlgorithm.RS256, JwsAlgorithm.RS384)) {
			JwsSigner signer = JwsSigner.fromRsaKeyPair(keyPair.getPrivate(), keyPair.getPublic(), algorithm);
			require(signer.getAlgorithm() == algorithm
					&& ((RSAPublicKey) signer.getPublicKey()).getModulus().equals(((RSAPublicKey) keyPair.getPublic()).getModulus()),
					"signer exposes only its selected algorithm and checked public projection");
			signer.warmUp(Duration.ofSeconds(10));
			String compact = signer.toCompactSerialization("JWT", KEY_ID, null,
					claims.getBytes(StandardCharsets.UTF_8), Duration.ofSeconds(10));
			String[] parts = compact.split("\\.");
			require(parts.length == 3 && new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8).equals(claims),
					"signer preserves exact accepted claims bytes");
			String name = algorithm == JwsAlgorithm.PS256 ? "RSASSA-PSS"
					: algorithm == JwsAlgorithm.RS256 ? "SHA256withRSA" : "SHA384withRSA";
			Signature verifier = Signature.getInstance(name);
			verifier.initVerify(keyPair.getPublic());
			if (algorithm == JwsAlgorithm.PS256)
				verifier.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
			verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
			require(verifier.verify(Base64.getUrlDecoder().decode(parts[2])), "independent signer verification");
			require(!signer.toString().contains(compact), "signer rendering excludes its credential");
			try {
				signer.warmUp(Duration.ZERO);
				throw new AssertionError("zero signing budget accepted");
			} catch (JwsSigningException failure) {
				require(failure.getReason() == JwsSigningException.Reason.BUDGET_EXHAUSTED
						&& failure.getCategory() == ErrorCategory.TRANSPORT && failure.isTemporaryCondition()
						&& failure.getCause() == null, "fixed signer budget failure");
			}
		}
		require(JwsSigningException.Reason.values().length == 3, "signer reason inventory");
		JwsSigner signer = JwsSigner.fromRsaKeyPair(keyPair.getPrivate(), keyPair.getPublic(), JwsAlgorithm.PS256);
		ClientAssertionSigningKey.Builder keyBuilder = ClientAssertionSigningKey.withSigner(signer);
		byte[] digest = new byte[32]; digest[0] = 7;
		ClientAssertionSigningKey key = keyBuilder.keyId(KEY_ID).certificateSha256Thumbprint(digest).build();
		digest[0] = 8;
		require(key.getKeyId().equals(Optional.of(KEY_ID)) && key.getCertificateSha256Thumbprint().orElseThrow()[0] == 7, "assertion key snapshot getters");
		key.getCertificateSha256Thumbprint().orElseThrow()[0] = 9;
		require(key.getCertificateSha256Thumbprint().orElseThrow()[0] == 7, "assertion key getter copies");
		ClientAssertionKeyProvider provider = ClientAssertionKeyProvider.fromKey(key);
		require(provider.getSigningKey(Duration.ofSeconds(1)) == key, "fixed assertion key provider");
		ClientAuthentication.PrivateKeyJwtBuilder authenticationBuilder = ClientAuthentication.withPrivateKeyJwt(provider);
		ClientAuthentication authentication = authenticationBuilder.audience(ClientAssertionAudience.TOKEN_ENDPOINT).audience(null)
				.assertionLifetime(Duration.ofSeconds(1)).assertionLifetime(null).build();
		require(ClientAuthentication.fromPrivateKeyJwt(provider) != null && !authentication.toString().contains(KEY_ID), "assertion factories and redaction");
		ClientAssertionProvider platform = remaining -> "header.claims.signature";
		ClientAuthentication supplied = ClientAuthentication.fromClientAssertion(platform, ISSUER);
		require(platform.getClientAssertion(Duration.ofSeconds(1)).equals("header.claims.signature")
				&& !supplied.toString().contains("header"), "platform-issued assertion factory and redaction");
		TokenExchangeRequest exchange = TokenExchangeRequest.withSubjectToken(SecurityToken.fromValue(SecurityTokenType.idTokenInstance(), "presented"))
				.requestedTokenType(SecurityTokenType.accessTokenInstance()).audiences(List.of("orders-api")).build();
		require(exchange.getSubjectToken().getType().equals(SecurityTokenType.idTokenInstance())
				&& exchange.getAudiences().equals(List.of("orders-api")) && !exchange.toString().contains("presented"),
				"token exchange request getters and redaction");
		AuthorizationServerMetadata role = AuthorizationServerMetadata.withIssuer(ISSUER).authorizationEndpoint(URI.create(ISSUER+"/a"))
				.tokenEndpoint(URI.create(ISSUER+"/t")).tokenEndpointAuthMethodsSupported(Set.of("private_key_jwt"))
				.tokenEndpointAuthSigningAlgValuesSupported(Set.of("PS256")).revocationEndpointAuthMethodsSupported(Set.of("private_key_jwt"))
				.revocationEndpointAuthSigningAlgValuesSupported(Set.of("RS384")).introspectionEndpointAuthSigningAlgValuesSupported(Set.of()).build();
		require(role.getTokenEndpointAuthSigningAlgValuesSupported().equals(Optional.of(Set.of("PS256")))
				&& role.getRevocationEndpointAuthMethodsSupported().equals(Optional.of(Set.of("private_key_jwt")))
				&& role.getRevocationEndpointAuthSigningAlgValuesSupported().equals(Optional.of(Set.of("RS384")))
				&& role.getIntrospectionEndpointAuthSigningAlgValuesSupported().equals(Optional.of(Set.of())), "assertion role metadata projections");
		OAuthClient.withAuthorizationServerMetadata(role).clientId("consumer").clientAuthentication(authentication).build();
	}

	private static @NonNull String signRs256(@NonNull String header, @NonNull String claims, @NonNull KeyPair keyPair) throws Exception {
		String signingInput = base64Url(header) + "." + base64Url(claims);
		Signature signature = Signature.getInstance("SHA256withRSA");
		signature.initSign(keyPair.getPrivate());
		signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
		return signingInput + "." + BASE64URL.encodeToString(signature.sign());
	}

	private static @NonNull String base64Url(@NonNull String text) {
		return BASE64URL.encodeToString(text.getBytes(StandardCharsets.UTF_8));
	}

	/**
	 * The big-endian octets of a positive integer with no leading zero octet (RFC 7518 section 6.3.1's
	 * Base64urlUInt).
	 */
	private static byte @NonNull [] unsignedBytes(@NonNull BigInteger value) {
		byte[] bytes = value.toByteArray();
		return bytes.length > 1 && bytes[0] == 0 ? Arrays.copyOfRange(bytes, 1, bytes.length) : bytes;
	}

	/**
	 * Records the events a consumer's observer receives. Key-set events must not occur here: every source the consumer
	 * validates with is static, and the remote one is never used.
	 */
	private static final class RecordingJoseObserver implements JoseObserver {
		private final List<JwsAlgorithm> validated = new ArrayList<>();
		private final List<RevetsecException> failures = new ArrayList<>();
		private final List<String> unexpected = new ArrayList<>();

		@Override
		public void didValidateJwt(@NonNull JwsAlgorithm algorithm, @NonNull Duration elapsed) {
			this.validated.add(algorithm);
		}

		@Override
		public void didFailToValidateJwt(@NonNull RevetsecException exception, @NonNull Duration elapsed) {
			this.failures.add(exception);

			if (exception instanceof JwksUnavailableException)
				this.unexpected.add("a static source made the key set unavailable");
		}

		@Override
		public void willFetchJwks(@NonNull URI jwksUri) {
			this.unexpected.add("willFetchJwks");
		}

		@Override
		public void didFailToFetchJwks(@NonNull URI jwksUri, @NonNull JwksUnavailableException exception,
																						@NonNull Boolean servingStaleKeys, @NonNull Duration elapsed) {
			this.unexpected.add("didFailToFetchJwks");
		}

		@Override
		public void didSkipJwk(@NonNull URI jwksUri, @NonNull Integer keyIndex, @NonNull JwkSkipReason reason) {
			this.unexpected.add("didSkipJwk " + reason);
		}
	}

 private static byte @NonNull [] issuerBodyWithCredentials(@NonNull OAuthServerResponse response) {
  require(response.getStatusCode() >= 100 && !response.getHeaders().containsKey("Location"), "server response ordinary fields");
  Optional<URI> location = response.getLocationWithCredentials();
  require(location.isEmpty() || location.orElseThrow().isAbsolute(), "server response redirect signature");
  require(response.toString().equals("OAuthServerResponse{<redacted>}"), "server response diagnostic boundary");
  return response.toHttpBodyWithCredentials();
 }

	private static void require(boolean condition, @NonNull String what) {
		if (!condition)
			throw new IllegalStateException("Public API check failed: " + what);
	}

 // Compile the restricted result accessors against the packaged JAR; public engine production follows separately.
 private static void issuerOutcomes(@NonNull OAuthAuthorizationResult authorization,@NonNull OAuthTokenResult token,
   @NonNull OAuthRevocationResult revocation,@NonNull OAuthIntrospectionResult introspection,@NonNull OAuthIssuerAccessTokenResult validation) {
  if(authorization instanceof OAuthAuthorizationResult.InteractionRequired required) {
   OAuthServerInteraction interaction=required.getInteraction();require(!interaction.getInteractionValue().isEmpty()
    && !interaction.getClientId().isEmpty() && interaction.getClientName()!=null && interaction.getRedirectUri().isAbsolute()
    && !interaction.getRequestedScopesByResource().isEmpty() && interaction.getExpiresAt()!=null,"restricted pending view");
  } else if(authorization instanceof OAuthAuthorizationResult.Completed completed) require(completed.getResponse()!=null,"completed response");
  else if(authorization instanceof OAuthAuthorizationResult.Denied denied) require(denied.getResponse()!=null,"denial response");
  else if(authorization instanceof OAuthAuthorizationResult.Rejected rejected) require(rejected.getReason()!=null&&rejected.getResponse()!=null,"authorization rejection");
  if(token instanceof OAuthTokenResult.Succeeded ok) require(ok.getResponse()!=null,"token response");
  else if(token instanceof OAuthTokenResult.Rejected bad) require(bad.getReason()!=null&&bad.getResponse()!=null,"token rejection");
  if(revocation instanceof OAuthRevocationResult.Succeeded ok) require(ok.getResponse()!=null,"revocation response");
  else if(revocation instanceof OAuthRevocationResult.Rejected bad) require(bad.getReason()!=null&&bad.getResponse()!=null,"revocation rejection");
  if(introspection instanceof OAuthIntrospectionResult.Succeeded ok) require(ok.getResponse()!=null,"introspection response");
  else if(introspection instanceof OAuthIntrospectionResult.Rejected bad) require(bad.getReason()!=null&&bad.getResponse()!=null,"introspection rejection");
  if(validation instanceof OAuthIssuerAccessTokenResult.Succeeded ok) require(ok.getAccessToken()!=null&&!ok.getGrantValue().isEmpty(),
    "issuer proof and checked grant handle");
  else if(validation instanceof OAuthIssuerAccessTokenResult.Rejected bad) require(bad.getReason()!=null&&bad.getAccessTokenReason()!=null
    && bad.getJoseReason()!=null&&bad.getBearerError()!=null,"issuer rejection without proof");
 }
    private static com.revetsec.jose.@NonNull Jwks parsedJwks(com.revetsec.jose.@NonNull JwksParseResult result) {
        if (!(result instanceof com.revetsec.jose.JwksParseResult.Succeeded success))
            throw new AssertionError("Expected successful fixture outcome: " + result);
        return success.getJwks();
    }

    private static com.revetsec.oauth.@NonNull AuthorizationResponse parsedCallback(com.revetsec.oauth.@NonNull AuthorizationResponseParseResult result) {
        if (!(result instanceof com.revetsec.oauth.AuthorizationResponseParseResult.Succeeded success))
            throw new AssertionError("Expected successful fixture outcome: " + result);
        return success.getResponse();
    }

    private static com.revetsec.oidc.@NonNull OidcProviderMetadata parsedOidcMetadata(com.revetsec.oidc.@NonNull OidcProviderMetadataParseResult result) {
        if (!(result instanceof com.revetsec.oidc.OidcProviderMetadataParseResult.Succeeded success))
            throw new AssertionError("Expected successful fixture outcome: " + result);
        return success.getMetadata();
    }

    private static com.revetsec.oidc.@NonNull OidcSessionReference parsedOidcReference(com.revetsec.oidc.@NonNull OidcSessionReferenceParseResult result) {
        if (!(result instanceof com.revetsec.oidc.OidcSessionReferenceParseResult.Succeeded success))
            throw new AssertionError("Expected successful fixture outcome: " + result);
        return success.getReference();
    }

    private static com.revetsec.oauth.@NonNull BearerToken parsedBearer(com.revetsec.oauth.@NonNull BearerTokenResult result) {
        if (!(result instanceof com.revetsec.oauth.BearerTokenResult.Present success))
            throw new AssertionError("Expected successful fixture outcome: " + result);
        return success.getToken();
    }

}
