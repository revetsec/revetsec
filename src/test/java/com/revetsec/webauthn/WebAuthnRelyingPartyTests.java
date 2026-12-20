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
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonBoolean;

import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.ScriptedWebAuthnStore;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class WebAuthnRelyingPartyTests {
    private static final String RP = "login.example.com";
    private static final String ORIGIN = "https://" + RP;
    private static final String NAMESPACE = "tenant";
    private static final byte[] HANDLE = {4, 5, 6};
    private static final byte[] CREDENTIAL_ID = {1, 2, 3};
    private static final byte[] AAGUID = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    };
    private static final byte[] BINDING = filled(65);
    private static final String BINDING_TEXT = Base64Url.encode(BINDING);
    /** Stands for a browser response without a clientExtensionResults member. */
    private static final String ABSENT_RESULTS = "";
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-10-09T12:00:00Z"), ZoneOffset.UTC);
    private static final WebAuthnRecoveryGate ADMIT = remaining -> new WebAuthnRecoveryGate.Permit() {
        @Override public @NonNull Boolean isCurrent() { return true; }
        @Override public void close() { }
    };

    @Test void nullClearsRequiredBuilderValuesAndBuildFailsClosed() {
        var options = WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice");
        assertThrows(NullPointerException.class, () -> options.userName(null).build());
        assertEquals("Alice", options.userName("alice").build().getUserDisplayName());
        assertThrows(NullPointerException.class, () -> options.userDisplayName(null).build());
        assertEquals("alice", options.userDisplayName("Alice").build().getUserName());

        assertThrows(NullPointerException.class, () -> configuredBuilder().relyingPartyName(null).build());
        assertThrows(NullPointerException.class, () -> configuredBuilder().allowedOrigins(null).build());
        assertThrows(NullPointerException.class, () -> configuredBuilder().credentialNamespace(null).build());
        assertThrows(NullPointerException.class, () -> configuredBuilder().store(null).build());
        assertThrows(NullPointerException.class, () -> configuredBuilder().stateSealer(null).build());
        assertThrows(NullPointerException.class, () -> configuredBuilder().recoveryGate(null).build());
        assertInstanceOf(WebAuthnRelyingParty.class, configuredBuilder().settings(null).build());
    }

    @Test void publicEnrollmentSignInAndPinnedReauthenticationUseCommittedState() throws Exception {
        WebAuthnStore store = new MemoryStore();
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var options = WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice Example").build();
        byte[] altered = options.getUserHandle(); altered[0] ^= 1;
        assertArrayEquals(HANDLE, options.getUserHandle());

        var enrollment = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
                rp.beginRegistrationResult(options, BINDING_TEXT));
        var registrationRequest = enrollment.getRequest();
        JsonObject creation = registrationRequest.getPublicKeyOptions();
        assertEquals(RP, ((JsonObject) creation.find("rp").orElseThrow()).find("id").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow());
        assertEquals("required", ((JsonObject) creation.find("authenticatorSelection").orElseThrow())
                .find("residentKey").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow());
        assertEquals(true, ((JsonObject) creation.find("extensions").orElseThrow())
                .find("credProps").filter(JsonBoolean.class::isInstance).map(JsonBoolean.class::cast).map(JsonBoolean::getValue).orElseThrow());
        assertTrue(((JsonArray) creation.find("excludeCredentials").orElseThrow()).getElements().isEmpty());
        JsonArray algorithms = (JsonArray) creation.find("pubKeyCredParams").orElseThrow();
        assertEquals(List.of(-7L, -8L, -257L), algorithms.getElements().stream()
                .map(value -> ((JsonObject) value).find("alg").filter(JsonNumber.class::isInstance).map(JsonNumber.class::cast).flatMap(JsonNumber::getLongValueExact).orElseThrow()).toList());
        assertTrue(registrationRequest.getJson().contains("\"publicKey\""));
        assertFalse(registrationRequest.toString().contains("alice"));
        String challenge = creation.find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow();
        assertEquals(32, Base64Url.decode(challenge).length);
        var registered = assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class,
                rp.completeRegistrationResult(registrationRequest.getCeremonyId(),
                        registrationJson(pair, challenge), BINDING_TEXT));
        assertArrayEquals(HANDLE, registered.getRegistration().getUserHandle());
        assertArrayEquals(CREDENTIAL_ID, registered.getRegistration().getCredentialId());
        assertEquals(NAMESPACE, registered.getRegistration().getCredentialNamespace());
        assertEquals(UUID.fromString("00010203-0405-0607-0809-0a0b0c0d0e0f"),
                registered.getRegistration().getAaguid().orElseThrow());
        assertFalse(registered.getRegistration().isBackupEligible());
        assertFalse(registered.getRegistration().isBackedUp());
        assertTrue(registered.getRegistration().isUserVerifiedAtRegistration());
        assertFalse(registered.getRegistration().toString().contains(Base64Url.encode(CREDENTIAL_ID)));
        for (WebAuthnStoreKey key : List.of(
                WebAuthnStoreKey.forCredential(NAMESPACE, RP, CREDENTIAL_ID),
                WebAuthnStoreKey.forAccountCredentialIndex(NAMESPACE, RP, HANDLE),
                WebAuthnStoreKey.forAccountFence(NAMESPACE, RP, HANDLE),
                WebAuthnStoreKey.forNamespaceClock(NAMESPACE, RP))) {
            byte[] before = assertInstanceOf(WebAuthnStoreEntry.Present.class,
                    assertInstanceOf(WebAuthnStoreReadResult.Available.class,
                            store.read(Set.of(key), Duration.ofSeconds(1)))
                            .getSnapshot().getEntry(key)).getVersion();
            assertEquals(WebAuthnStoreCommitResult.COMMITTED, rp.resealStoreEntry(key).getStatus());
            byte[] after = assertInstanceOf(WebAuthnStoreEntry.Present.class,
                    assertInstanceOf(WebAuthnStoreReadResult.Available.class,
                            store.read(Set.of(key), Duration.ofSeconds(1)))
                            .getSnapshot().getEntry(key)).getVersion();
            assertFalse(Arrays.equals(before, after));
        }
        assertEquals(WebAuthnStoreCommitResult.CONFLICT, rp.resealStoreEntry(
                WebAuthnStoreKey.forCredential(NAMESPACE, RP, new byte[] {99})).getStatus());
        assertThrows(IllegalArgumentException.class, () -> rp.resealStoreEntry(
                WebAuthnStoreKey.forCeremony(NAMESPACE, RP, new byte[32])));
        assertThrows(IllegalArgumentException.class, () -> rp.resealStoreEntry(
                WebAuthnStoreKey.forAccountFence("other", RP, HANDLE)));
        assertInstanceOf(WebAuthnRegistrationResult.Rejected.class,
                rp.completeRegistrationResult(registrationRequest.getCeremonyId(),
                        registrationJson(pair, challenge), BINDING_TEXT));
        var laterEnrollment = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
                rp.beginRegistrationResult(options, BINDING_TEXT));
        JsonArray exclusions = (JsonArray) laterEnrollment.getRequest().getPublicKeyOptions()
                .find("excludeCredentials").orElseThrow();
        assertEquals(1, exclusions.getElements().size());
        assertEquals(Base64Url.encode(CREDENTIAL_ID), ((JsonObject) exclusions.getElements().get(0))
                .find("id").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow());

        var signIn = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginAuthenticationResult(BINDING_TEXT));
        JsonObject request = signIn.getRequest().getPublicKeyOptions();
        assertFalse(request.getMembers().containsKey("allowCredentials"));
        String assertionChallenge = request.find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow();
        String wrongBinding = Base64Url.encode(filled(99));
        assertInstanceOf(WebAuthnAuthenticationResult.Rejected.class,
                rp.completeAuthenticationResult(signIn.getRequest().getCeremonyId(),
                        assertionJson(pair.getPrivate(), assertionChallenge, 1), wrongBinding));
        KeyPair attacker = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        assertInstanceOf(WebAuthnAuthenticationResult.Rejected.class,
                rp.completeAuthenticationResult(signIn.getRequest().getCeremonyId(),
                        assertionJson(attacker.getPrivate(), assertionChallenge, 1), BINDING_TEXT));
        var authenticated = assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class,
                rp.completeAuthenticationResult(signIn.getRequest().getCeremonyId(),
                        assertionJson(pair.getPrivate(), assertionChallenge, 1), BINDING_TEXT));
        assertArrayEquals(HANDLE, authenticated.getAuthentication().getUserHandle());
        assertTrue(authenticated.getAuthentication().isUserVerificationEstablished());
        assertFalse(authenticated.getAuthentication().isBackupEligible());
        assertFalse(authenticated.getAuthentication().isBackedUp());

        var signInAtStepUpRoute = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginAuthenticationResult(BINDING_TEXT));
        assertInstanceOf(WebAuthnReauthenticationResult.Rejected.class,
                rp.completeReauthenticationResult(HANDLE, "transfer",
                        signInAtStepUpRoute.getRequest().getCeremonyId(),
                        assertionJson(pair.getPrivate(), signInAtStepUpRoute.getRequest().getPublicKeyOptions()
                                .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow(), 2), BINDING_TEXT));

        var wrongPurpose = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginReauthenticationResult(HANDLE, "transfer", BINDING_TEXT));
        assertInstanceOf(WebAuthnReauthenticationResult.Rejected.class,
                rp.completeReauthenticationResult(HANDLE, "withdraw",
                        wrongPurpose.getRequest().getCeremonyId(),
                        assertionJson(pair.getPrivate(), wrongPurpose.getRequest().getPublicKeyOptions()
                                .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow(), 3), BINDING_TEXT));

        var wrongAccount = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginReauthenticationResult(HANDLE, "transfer", BINDING_TEXT));
        assertInstanceOf(WebAuthnReauthenticationResult.Rejected.class,
                rp.completeReauthenticationResult(new byte[] {9}, "transfer",
                        wrongAccount.getRequest().getCeremonyId(),
                        assertionJson(pair.getPrivate(), wrongAccount.getRequest().getPublicKeyOptions()
                                .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow(), 4), BINDING_TEXT));

        var stepUp = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginReauthenticationResult(HANDLE, "transfer", BINDING_TEXT));
        var stepUpProof = assertInstanceOf(WebAuthnReauthenticationResult.Succeeded.class,
                rp.completeReauthenticationResult(HANDLE, "transfer", stepUp.getRequest().getCeremonyId(),
                        assertionJson(pair.getPrivate(), stepUp.getRequest().getPublicKeyOptions()
                                .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow(), 5), BINDING_TEXT));
        assertEquals(stepUp.getRequest().getCeremonyId(), stepUpProof.getReauthentication().getCeremonyId());
        assertEquals("transfer", stepUpProof.getReauthentication().getActionPurpose());
        assertFalse(stepUpProof.getReauthentication().isBackupEligible());
        assertFalse(stepUpProof.getReauthentication().isBackedUp());
    }

    @Test void registrationWithoutDiscoverabilityReportCompletesAndTheCredentialSignsIn() throws Exception {
        for (String results : List.of("{}", "{\"credProps\":{}}", ABSENT_RESULTS,
                "{\"prf\":{\"enabled\":true}}")) {
            MemoryStore store = new MemoryStore();
            WebAuthnRelyingParty rp = relyingParty(store, ADMIT);
            KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            var started = beginEnrollment(rp);
            var registered = assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class,
                    rp.completeRegistrationResult(started.getCeremonyId(),
                            withResults(registrationJson(pair, challenge(started)), results), BINDING_TEXT), results);
            assertArrayEquals(HANDLE, registered.getRegistration().getUserHandle());
            assertArrayEquals(CREDENTIAL_ID, registered.getRegistration().getCredentialId());

            long counter = 0;
            for (String signInResults : List.of("{}", "{\"appid\":false}", "{\"credProps\":{}}", ABSENT_RESULTS)) {
                var signIn = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                        rp.beginAuthenticationResult(BINDING_TEXT));
                var authenticated = assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class,
                        rp.completeAuthenticationResult(signIn.getRequest().getCeremonyId(),
                                withResults(assertionJson(pair.getPrivate(), challenge(signIn), ++counter),
                                        signInResults), BINDING_TEXT), signInResults);
                assertArrayEquals(HANDLE, authenticated.getAuthentication().getUserHandle());
                assertArrayEquals(CREDENTIAL_ID, authenticated.getAuthentication().getCredentialId());
                assertTrue(authenticated.getAuthentication().isUserVerificationEstablished());

                var stepUp = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                        rp.beginReauthenticationResult(HANDLE, "transfer", BINDING_TEXT));
                assertInstanceOf(WebAuthnReauthenticationResult.Succeeded.class,
                        rp.completeReauthenticationResult(HANDLE, "transfer", stepUp.getRequest().getCeremonyId(),
                                withResults(assertionJson(pair.getPrivate(), challenge(stepUp), ++counter),
                                        signInResults), BINDING_TEXT), signInResults);
            }
        }
    }

    @Test void nonDiscoverableOrMistypedRegistrationResultsStoreNothingAndLeaveTheCeremonyUsable() throws Exception {
        MemoryStore store = new MemoryStore();
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var started = beginEnrollment(rp);
        byte[] response = registrationJson(pair, challenge(started));
        int commits = store.commits;
        for (String results : List.of("{\"credProps\":{\"rk\":false}}", "{\"credProps\":{\"rk\":\"true\"}}",
                "{\"credProps\":{\"rk\":null}}", "{\"credProps\":null}", "{\"credProps\":[]}", "null", "[]"))
            assertInstanceOf(WebAuthnRegistrationResult.Rejected.class,
                    rp.completeRegistrationResult(started.getCeremonyId(), withResults(response, results),
                            BINDING_TEXT), results);
        assertEquals(commits, store.commits);
        assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class,
                rp.completeRegistrationResult(started.getCeremonyId(), withResults(response, "{}"), BINDING_TEXT));
    }

    @Test void usedOrMistypedAppIdResultReleasesNoSignInOrReauthenticationProof() throws Exception {
        MemoryStore store = new MemoryStore();
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        enroll(rp, pair, WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice").build());
        var signIn = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginAuthenticationResult(BINDING_TEXT));
        var stepUp = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginReauthenticationResult(HANDLE, "transfer", BINDING_TEXT));
        byte[] signInResponse = assertionJson(pair.getPrivate(), challenge(signIn), 1);
        byte[] stepUpResponse = assertionJson(pair.getPrivate(), challenge(stepUp), 2);
        int commits = store.commits;
        for (String results : List.of("{\"appid\":true}", "{\"appid\":null}", "{\"appid\":\"false\"}",
                "{\"appid\":0}", "null", "[]")) {
            assertInstanceOf(WebAuthnAuthenticationResult.Rejected.class,
                    rp.completeAuthenticationResult(signIn.getRequest().getCeremonyId(),
                            withResults(signInResponse, results), BINDING_TEXT), results);
            assertInstanceOf(WebAuthnReauthenticationResult.Rejected.class,
                    rp.completeReauthenticationResult(HANDLE, "transfer", stepUp.getRequest().getCeremonyId(),
                            withResults(stepUpResponse, results), BINDING_TEXT), results);
        }
        assertEquals(commits, store.commits);
        assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class,
                rp.completeAuthenticationResult(signIn.getRequest().getCeremonyId(),
                        withResults(signInResponse, "{\"appid\":false}"), BINDING_TEXT));
        assertInstanceOf(WebAuthnReauthenticationResult.Succeeded.class,
                rp.completeReauthenticationResult(HANDLE, "transfer", stepUp.getRequest().getCeremonyId(),
                        withResults(stepUpResponse, "{\"appid\":false}"), BINDING_TEXT));
    }

    @Test void signedAssertionForAnAppIdOrAnotherRelyingPartyIsRejectedWhateverTheAppIdResultSays() throws Exception {
        MemoryStore store = new MemoryStore();
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        enroll(rp, pair, WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice").build());
        var signIn = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginAuthenticationResult(BINDING_TEXT));
        int commits = store.commits;
        for (String identity : List.of(ORIGIN + "/appid.json", ORIGIN, "other.example.com")) {
            byte[] auth = assertionAuth(1);
            System.arraycopy(hash(json(identity)), 0, auth, 0, 32);
            byte[] response = assertionJson(pair.getPrivate(), challenge(signIn), auth);
            for (String results : List.of(ABSENT_RESULTS, "{}", "{\"appid\":false}", "{\"appid\":true}"))
                assertInstanceOf(WebAuthnAuthenticationResult.Rejected.class,
                        rp.completeAuthenticationResult(signIn.getRequest().getCeremonyId(),
                                withResults(response, results), BINDING_TEXT), identity + " " + results);
        }
        assertEquals(commits, store.commits);
        assertInstanceOf(WebAuthnAuthenticationResult.Succeeded.class,
                rp.completeAuthenticationResult(signIn.getRequest().getCeremonyId(),
                        assertionJson(pair.getPrivate(), challenge(signIn), 1), BINDING_TEXT));
    }

    @Test void zeroAaguidIsReportedAsAbsent() throws Exception {
        WebAuthnRelyingParty rp = relyingParty(new MemoryStore(), ADMIT);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var started = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
                rp.beginRegistrationResult(WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                        .userName("alice").userDisplayName("Alice").build(), BINDING_TEXT));
        String challenge = started.getRequest().getPublicKeyOptions().find("challenge")
                .filter(JsonString.class::isInstance).map(JsonString.class::cast)
                .map(JsonString::getValue).orElseThrow();
        var completed = assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class,
                rp.completeRegistrationResult(started.getRequest().getCeremonyId(),
                        registrationJson(pair, challenge, new byte[16]), BINDING_TEXT));
        assertTrue(completed.getRegistration().getAaguid().isEmpty());
    }

    @Test void registrationMetadataRejectsMalformedAaguidAndImpossibleBackupState() {
        byte[] id = {1};
        assertThrows(IllegalArgumentException.class, () -> new WebAuthnRegistration(WebAuthnRegistrationMode.PASSKEY, "ns", "example.com",
                HANDLE, id, new byte[15], false, false, true));
        assertThrows(IllegalArgumentException.class, () -> new WebAuthnRegistration(WebAuthnRegistrationMode.PASSKEY, "ns", "example.com",
                HANDLE, id, new byte[16], false, true, true));

        byte[] lowHalfOnly = new byte[16];
        lowHalfOnly[15] = 1;
        assertEquals(new UUID(0L, 1L), new WebAuthnRegistration(WebAuthnRegistrationMode.PASSKEY, "ns", "example.com", HANDLE, id,
                lowHalfOnly, true, true, true).getAaguid().orElseThrow());
        byte[] highHalfOnly = new byte[16];
        highHalfOnly[0] = 0x10;
        WebAuthnRegistration high = new WebAuthnRegistration(WebAuthnRegistrationMode.PASSKEY, "ns", "example.com", HANDLE, id,
                highHalfOnly, true, false, false);
        assertEquals(new UUID(0x1000_0000_0000_0000L, 0L), high.getAaguid().orElseThrow());
        assertTrue(high.isBackupEligible().booleanValue());
        assertFalse(high.isBackedUp().booleanValue());
        assertFalse(high.isUserVerifiedAtRegistration().booleanValue());
    }

    @Test void configurationAndUncertainBeginDoNotReleaseBrowserOptions() {
        MemoryStore store = new MemoryStore();
        assertThrows(IllegalArgumentException.class,
                () -> WebAuthnRelyingParty.withRelyingPartyId("EXAMPLE.com"));
        assertThrows(IllegalArgumentException.class,
                () -> WebAuthnRelyingParty.withRelyingPartyId("example.com")
                        .allowedOrigins(Set.of("https://other.example.net")));
        assertThrows(IllegalArgumentException.class,
                () -> WebAuthnRelyingParty.withRelyingPartyId(RP)
                        .allowedOrigins(Set.of(ORIGIN + "/path")));
        assertThrows(IllegalArgumentException.class,
                () -> WebAuthnRelyingParty.withRelyingPartyId(RP)
                        .allowedOrigins(Set.of("http://" + RP)));
        assertThrows(IllegalArgumentException.class,
                () -> WebAuthnRelyingParty.withRelyingPartyId(RP)
                        .allowedOrigins(Set.of(ORIGIN + ":443")));
        assertThrows(NullPointerException.class,
                () -> WebAuthnRelyingParty.withRelyingPartyId(RP)
                        .relyingPartyName("Name").allowedOrigins(Set.of(ORIGIN))
                        .credentialNamespace(NAMESPACE).store(store).stateSealer(sealer()).build());
        store.nextCommit = WebAuthnStoreCommitResult.UNKNOWN;
        var unknown = relyingParty(store, ADMIT).beginAuthenticationResult(BINDING_TEXT);
        assertInstanceOf(WebAuthnAuthenticationRequestResult.Indeterminate.class, unknown);
        assertFalse(unknown.toString().contains("challenge"));
        int reads = store.reads;
        WebAuthnRelyingParty denied = relyingParty(store, remaining -> null);
        assertInstanceOf(WebAuthnAuthenticationRequestResult.Unavailable.class,
                denied.beginAuthenticationResult(BINDING_TEXT));
        assertEquals(reads, store.reads);
        assertThrows(IllegalArgumentException.class, () -> denied.beginAuthenticationResult("not-random"));
        assertInstanceOf(WebAuthnAuthenticationResult.Rejected.class,
                denied.completeAuthenticationResult("not-a-ceremony", new byte[] {1}, BINDING_TEXT));
    }

    @Test void configuredCeremonyLifetimeAndExclusionCapAffectCommittedRequests() throws Exception {
        MemoryStore store = new MemoryStore();
        TestClock clock = TestClock.fromInstant(CLOCK.instant());
        WebAuthnSettings settings = WebAuthnSettings.builder().ceremonyLifetime(Duration.ofSeconds(30))
                .maximumExcludedCredentials(1).build();
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT, settings, clock);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var options = WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice Example").build();
        var expiring = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
                rp.beginRegistrationResult(options, BINDING_TEXT));
        assertEquals(30_000L, expiring.getRequest().getPublicKeyOptions()
                .find("timeout").filter(JsonNumber.class::isInstance).map(JsonNumber.class::cast).flatMap(JsonNumber::getLongValueExact).orElseThrow());
        store.source.advance(Duration.ofSeconds(31));
        clock.advance(Duration.ofSeconds(31));
        assertInstanceOf(WebAuthnRegistrationResult.Rejected.class,
                rp.completeRegistrationResult(expiring.getRequest().getCeremonyId(),
                        registrationJson(pair, expiring.getRequest().getPublicKeyOptions()
                                .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow()), BINDING_TEXT));
        enroll(rp, pair, options);
        assertEquals(WebAuthnRejectionReason.CREDENTIAL_LIMIT_REACHED,
                assertInstanceOf(WebAuthnRegistrationRequestResult.Rejected.class,
                        rp.beginRegistrationResult(options, BINDING_TEXT)).getReason());
        var signIn = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginAuthenticationResult(BINDING_TEXT));
        assertEquals(30_000L, signIn.getRequest().getPublicKeyOptions()
                .find("timeout").filter(JsonNumber.class::isInstance).map(JsonNumber.class::cast).flatMap(JsonNumber::getLongValueExact).orElseThrow());
    }

    @Test void knownCompletionAfterCeremonyExpiryRequiresReconciliationWithoutProof() throws Exception {
        MemoryStore store = new MemoryStore();
        TestClock clock = TestClock.fromInstant(CLOCK.instant());
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT,
                WebAuthnSettings.builder().ceremonyLifetime(Duration.ofSeconds(30)).build(), clock);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var options = WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice Example").build();
        var begin = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
                rp.beginRegistrationResult(options, BINDING_TEXT));
        store.afterCommit = () -> { store.source.advance(Duration.ofSeconds(31)); clock.advance(Duration.ofSeconds(31)); };
        assertInstanceOf(WebAuthnRegistrationResult.ReconciliationRequired.class,
                rp.completeRegistrationResult(begin.getRequest().getCeremonyId(),
                        registrationJson(pair, begin.getRequest().getPublicKeyOptions()
                                .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow()), BINDING_TEXT));
    }

    @Test void confirmedConflictsRetryButRejectedResponsesDoNotAdvanceClock() throws Exception {
        MemoryStore store = new MemoryStore();
        TestClock clock = TestClock.fromInstant(CLOCK.instant());
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT,
                WebAuthnSettings.builder().build(), clock);
        store.nextCommit = WebAuthnStoreCommitResult.CONFLICT;
        var begun = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginAuthenticationResult(BINDING_TEXT));
        assertTrue(store.reads >= 2);
        int version = store.version;
        store.source.advance(Duration.ofSeconds(2));
        clock.advance(Duration.ofSeconds(2));
        assertInstanceOf(WebAuthnAuthenticationResult.Rejected.class,
                rp.completeAuthenticationResult(begun.getRequest().getCeremonyId(),
                        new byte[] {1}, BINDING_TEXT));
        assertEquals(version, store.version);

        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var options = WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice Example").build();
        var enrollment = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
                rp.beginRegistrationResult(options, BINDING_TEXT));
        store.nextCommit = WebAuthnStoreCommitResult.CONFLICT;
        assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class,
                rp.completeRegistrationResult(enrollment.getRequest().getCeremonyId(),
                        registrationJson(pair, enrollment.getRequest().getPublicKeyOptions()
                                .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow()), BINDING_TEXT));
    }

    @Test void configuredParserCapsRejectOversizedBrowserComponents() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var options = WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice Example").build();
        byte[] auth = registrationAuth(pair);
        byte[] att = attestation(auth);
        String sampleChallenge = Base64Url.encode(filled(10));
        byte[] body = registrationJson(pair, sampleChallenge);
        int clientBytes = clientJson("webauthn.create", sampleChallenge).length;
        List<WebAuthnSettings> constrained = List.of(
                WebAuthnSettings.builder().maximumResponseBodyBytes(body.length - 1).build(),
                WebAuthnSettings.builder().maximumClientDataJsonBytes(clientBytes - 1).build(),
                WebAuthnSettings.builder().maximumAttestationObjectBytes(att.length - 1).build(),
                WebAuthnSettings.builder().maximumAuthenticatorDataBytes(auth.length - 1).build());
        for (WebAuthnSettings settings : constrained) {
            WebAuthnRelyingParty rp = relyingParty(new MemoryStore(), ADMIT, settings, CLOCK);
            var started = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
                    rp.beginRegistrationResult(options, BINDING_TEXT));
            assertInstanceOf(WebAuthnRegistrationResult.Rejected.class,
                    rp.completeRegistrationResult(started.getRequest().getCeremonyId(),
                            registrationJson(pair, started.getRequest().getPublicKeyOptions()
                                    .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow()), BINDING_TEXT));
        }

        MemoryStore authenticatedStore = new MemoryStore();
        enroll(relyingParty(authenticatedStore, ADMIT), pair, options);
        int assertionClientBytes = clientJson("webauthn.get", sampleChallenge).length;
        WebAuthnSettings strict = WebAuthnSettings.builder()
                .maximumClientDataJsonBytes(assertionClientBytes - 1).build();
        WebAuthnRelyingParty authentication = relyingParty(authenticatedStore, ADMIT, strict, CLOCK);
        var started = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                authentication.beginAuthenticationResult(BINDING_TEXT));
        assertInstanceOf(WebAuthnAuthenticationResult.Rejected.class,
                authentication.completeAuthenticationResult(started.getRequest().getCeremonyId(),
                        assertionJson(pair.getPrivate(), started.getRequest().getPublicKeyOptions()
                                .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow(), 1), BINDING_TEXT));
    }

    @Test void configuredOperationBudgetIsPassedToStore() {
        AtomicReference<Duration> observed = new AtomicReference<>();
        WebAuthnStore store = new WebAuthnStore() {
            @Override public @NonNull WebAuthnStoreReadResult read(
                    @NonNull Set<@NonNull WebAuthnStoreKey> keys, @NonNull Duration remainingBudget) {
                observed.set(remainingBudget);
                return WebAuthnStoreReadResult.Unavailable.get();
            }
            @Override public @NonNull WebAuthnStoreCommitReceipt compareAndCommit(
                    @NonNull WebAuthnStoreWrite write, @NonNull Duration remainingBudget) {
                throw new AssertionError("No commit after unavailable read");
            }
        };
        WebAuthnSettings settings = WebAuthnSettings.builder()
                .operationTimeout(Duration.ofSeconds(1)).build();
        assertInstanceOf(WebAuthnAuthenticationRequestResult.Unavailable.class,
                relyingParty(store, ADMIT, settings, CLOCK).beginAuthenticationResult(BINDING_TEXT));
        Duration received = observed.get();
        assertTrue(received != null && !received.isNegative() && !received.isZero()
                && received.compareTo(Duration.ofSeconds(1)) <= 0);
    }

    @Test void removalRevokesPendingAssertionsAndPermanentlyReservesCredentialId() throws Exception {
        MemoryStore store = new MemoryStore();
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var options = WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice Example").build();
        enroll(rp, pair, options);

        var listed = assertInstanceOf(WebAuthnCredentialListResult.Listed.class,
                rp.listCredentialsResult(HANDLE));
        assertEquals(1, listed.getCredentialIds().size());
        byte[] leaked = listed.getCredentialIds().get(0);
        assertArrayEquals(CREDENTIAL_ID, leaked);
        leaked[0] ^= 1;
        assertArrayEquals(CREDENTIAL_ID, listed.getCredentialIds().get(0));

        var pending = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginAuthenticationResult(BINDING_TEXT));
        assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class,
                rp.removeCredentialResult(HANDLE, CREDENTIAL_ID));
        assertTrue(assertInstanceOf(WebAuthnCredentialListResult.Listed.class,
                rp.listCredentialsResult(HANDLE)).getCredentialIds().isEmpty());
        assertInstanceOf(WebAuthnAuthenticationResult.Rejected.class,
                rp.completeAuthenticationResult(pending.getRequest().getCeremonyId(),
                        assertionJson(pair.getPrivate(), pending.getRequest().getPublicKeyOptions()
                                .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow(), 1), BINDING_TEXT));
        assertInstanceOf(WebAuthnCredentialRemovalResult.Absent.class,
                rp.removeCredentialResult(HANDLE, CREDENTIAL_ID));

        var reenroll = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
                rp.beginRegistrationResult(options, BINDING_TEXT));
        assertInstanceOf(WebAuthnRegistrationResult.Rejected.class,
                rp.completeRegistrationResult(reenroll.getRequest().getCeremonyId(),
                        registrationJson(pair, reenroll.getRequest().getPublicKeyOptions()
                                .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow()), BINDING_TEXT));
    }

    @Test void disablingAccountFencesPendingCeremoniesButStillAllowsRemoval() throws Exception {
        MemoryStore store = new MemoryStore();
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var options = WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice Example").build();
        enroll(rp, pair, options);
        var pending = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginAuthenticationResult(BINDING_TEXT));
        assertInstanceOf(WebAuthnAccountDisableResult.Disabled.class, rp.disableAccountResult(HANDLE));
        assertInstanceOf(WebAuthnAccountDisableResult.Disabled.class, rp.disableAccountResult(HANDLE));
        assertInstanceOf(WebAuthnAuthenticationResult.Rejected.class,
                rp.completeAuthenticationResult(pending.getRequest().getCeremonyId(),
                        assertionJson(pair.getPrivate(), pending.getRequest().getPublicKeyOptions()
                                .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow(), 1), BINDING_TEXT));
        assertInstanceOf(WebAuthnRegistrationRequestResult.Rejected.class,
                rp.beginRegistrationResult(options, BINDING_TEXT));
        assertInstanceOf(WebAuthnAuthenticationRequestResult.Rejected.class,
                rp.beginReauthenticationResult(HANDLE, "transfer", BINDING_TEXT));
        assertInstanceOf(WebAuthnCredentialRemovalResult.Removed.class,
                rp.removeCredentialResult(HANDLE, CREDENTIAL_ID));
    }

    @Test void disablingBeforeEnrollmentCreatesAResistantFence() {
        MemoryStore store = new MemoryStore();
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT);
        var options = WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice Example").build();
        assertInstanceOf(WebAuthnAccountDisableResult.Disabled.class, rp.disableAccountResult(HANDLE));
        assertInstanceOf(WebAuthnRegistrationRequestResult.Rejected.class,
                rp.beginRegistrationResult(options, BINDING_TEXT));
        assertTrue(assertInstanceOf(WebAuthnCredentialListResult.Listed.class,
                rp.listCredentialsResult(HANDLE)).getCredentialIds().isEmpty());
    }

    @Test void managementUncertaintyAndRecoveryDenialWithholdConfirmedState() throws Exception {
        MemoryStore store = new MemoryStore();
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var options = WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice Example").build();
        enroll(rp, pair, options);
        store.nextCommit = WebAuthnStoreCommitResult.UNKNOWN;
        assertInstanceOf(WebAuthnCredentialRemovalResult.Indeterminate.class,
                rp.removeCredentialResult(HANDLE, CREDENTIAL_ID));
        assertEquals(1, assertInstanceOf(WebAuthnCredentialListResult.Listed.class,
                rp.listCredentialsResult(HANDLE)).getCredentialIds().size());
        store.nextCommit = WebAuthnStoreCommitResult.CONFLICT;
        assertInstanceOf(WebAuthnAccountDisableResult.Disabled.class,
                rp.disableAccountResult(HANDLE));
        WebAuthnRelyingParty denied = relyingParty(store, remaining -> null);
        int before = store.reads;
        assertInstanceOf(WebAuthnCredentialListResult.Unavailable.class,
                denied.listCredentialsResult(HANDLE));
        assertInstanceOf(WebAuthnCredentialRemovalResult.Unavailable.class,
                denied.removeCredentialResult(HANDLE, CREDENTIAL_ID));
        assertInstanceOf(WebAuthnAccountDisableResult.Unavailable.class,
                denied.disableAccountResult(HANDLE));
        assertEquals(before, store.reads);
    }

    @Test void checkedReauthenticationPinsEntryExpectedHandleAcrossStoreCallbackMutation() throws Exception {
        MemoryStore store = new MemoryStore();
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        enroll(rp, pair, WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice").build());
        var prepared = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginReauthenticationResult(HANDLE, "transfer", BINDING_TEXT));
        byte[] expectedAtEntry = {9, 9, 9};
        byte[] originalExpected = expectedAtEntry.clone();
        store.afterRead = () -> System.arraycopy(HANDLE, 0, expectedAtEntry, 0, HANDLE.length);
        int beforeCommits = store.commits;
        WebAuthnReauthenticationResult result = rp.completeReauthenticationResult(expectedAtEntry, "transfer",
                prepared.getRequest().getCeremonyId(), assertionJson(pair.getPrivate(), challenge(prepared), 1), BINDING_TEXT);
        assertArrayEquals(HANDLE, expectedAtEntry, "actual-callback-mutated-caller-array");
        assertFalse(Arrays.equals(originalExpected, HANDLE));
        assertEquals(WebAuthnRejectionReason.ACCOUNT_MISMATCH,
                assertInstanceOf(WebAuthnReauthenticationResult.Rejected.class, result,
                "entry-expected-account-cannot-follow-store-callback-alias").getReason());
        assertEquals(beforeCommits, store.commits, "refused-before-any-write");
    }

    @Test void checkedReauthenticationKeepsMatchingEntryHandleWhenCallbackMutatesCallerAway() throws Exception {
        MemoryStore store = new MemoryStore();
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        enroll(rp, pair, WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice").build());
        var prepared = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginReauthenticationResult(HANDLE, "transfer", BINDING_TEXT));
        byte[] expectedAtEntry = HANDLE.clone();
        store.afterCommit = () -> Arrays.fill(expectedAtEntry, (byte) 9);
        int beforeVersion = store.version;
        int beforeCommits = store.commits;
        var success = assertInstanceOf(WebAuthnReauthenticationResult.Succeeded.class,
                rp.completeReauthenticationResult(expectedAtEntry, "transfer", prepared.getRequest().getCeremonyId(),
                        assertionJson(pair.getPrivate(), challenge(prepared), 1), BINDING_TEXT));
        assertFalse(Arrays.equals(expectedAtEntry, HANDLE), "actual-callback-changed-caller-ownership");
        assertArrayEquals(HANDLE, success.getReauthentication().getUserHandle());
        assertEquals(prepared.getRequest().getCeremonyId(), success.getReauthentication().getCeremonyId());
        assertEquals(1, store.commits - beforeCommits);
        assertEquals(2, store.version - beforeVersion);
    }

    @Test void checkedReauthenticationProofIsScopedRestrictedRedactedAndDefensive() throws Exception {
        MemoryStore store = new MemoryStore();
        WebAuthnRelyingParty rp = relyingParty(store, ADMIT);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        enroll(rp, pair, WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice").build());
        var prepared = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginReauthenticationResult(HANDLE, "remove-credential", BINDING_TEXT));
        WebAuthnReauthenticationResult result = rp.completeReauthenticationResult(HANDLE,
                "remove-credential", prepared.getRequest().getCeremonyId(),
                assertionJson(pair.getPrivate(), challenge(prepared), 1), BINDING_TEXT);
        var proof = assertInstanceOf(WebAuthnReauthenticationResult.Succeeded.class, result).getReauthentication();
        assertEquals("WebAuthnRelyingParty{<redacted>}", rp.toString());
        assertEquals(NAMESPACE, proof.getCredentialNamespace());
        assertEquals(RP, proof.getRelyingPartyId());
        assertEquals("remove-credential", proof.getActionPurpose());
        assertEquals(prepared.getRequest().getCeremonyId(), proof.getCeremonyId());
        byte[] handle = proof.getUserHandle();
        byte[] credential = proof.getCredentialId();
        assertArrayEquals(HANDLE, handle);
        assertArrayEquals(CREDENTIAL_ID, credential);
        Arrays.fill(handle, (byte) 0);
        Arrays.fill(credential, (byte) 0);
        assertArrayEquals(HANDLE, proof.getUserHandle());
        assertArrayEquals(CREDENTIAL_ID, proof.getCredentialId());
        assertEquals("WebAuthnReauthentication{identity=<redacted>}", proof.toString());
        assertEquals("WebAuthnReauthenticationResult{<redacted>}", result.toString());
        assertEquals(0, WebAuthnReauthentication.class.getConstructors().length);
        assertEquals(0, WebAuthnReauthenticationResult.class.getConstructors().length);
        assertEquals(5, WebAuthnReauthenticationResult.class.getPermittedSubclasses().length);
        for (Class<?> type : WebAuthnReauthenticationResult.class.getPermittedSubclasses()) {
            assertEquals(0, type.getConstructors().length);
            if (type != WebAuthnReauthenticationResult.Succeeded.class)
                for (var method : type.getMethods())
                    assertFalse(method.getReturnType() == WebAuthnReauthentication.class);
        }
    }

    @Test void checkedReauthenticationSucceeded() throws Exception {
        assertCheckedOutcome(CheckedOutcome.SUCCEEDED);
    }

    @Test void checkedReauthenticationForAnotherActionLeavesTheCeremonyPending() throws Exception {
        assertCheckedOutcome(CheckedOutcome.REJECTED_CONTEXT);
    }

    @Test void checkedReauthenticationUnavailable() throws Exception {
        assertCheckedOutcome(CheckedOutcome.UNAVAILABLE);
    }

    @Test void checkedReauthenticationUnknownWithoutEffect() throws Exception {
        assertCheckedOutcome(CheckedOutcome.UNKNOWN_NO_EFFECT);
    }

    @Test void checkedReauthenticationUnknownAfterAppliedCommit() throws Exception {
        assertCheckedOutcome(CheckedOutcome.UNKNOWN_APPLIED);
    }

    @Test void checkedReauthenticationKnownCommitAfterExpiry() throws Exception {
        assertCheckedOutcome(CheckedOutcome.RECONCILIATION_EXPIRY);
    }

    @Test void checkedReauthenticationKnownCommitAfterRecoveryLoss() throws Exception {
        assertCheckedOutcome(CheckedOutcome.RECONCILIATION_RECOVERY);
    }

    @Test void checkedReauthenticationCancelledBeforeStorage() throws Exception {
        assertCheckedOutcome(CheckedOutcome.CANCELLED);
    }

    private void assertCheckedOutcome(@NonNull CheckedOutcome outcome) throws Exception {
        MemoryStore store = new MemoryStore();
        TestClock clock = TestClock.fromInstant(CLOCK.instant());
        var allowed = new java.util.concurrent.atomic.AtomicBoolean(true);
        WebAuthnRecoveryGate gate = remaining -> new WebAuthnRecoveryGate.Permit() {
            @Override public @NonNull Boolean isCurrent() { return allowed.get(); }
            @Override public void close() { }
        };
        WebAuthnRelyingParty rp = relyingParty(store, gate,
                WebAuthnSettings.builder().ceremonyLifetime(Duration.ofSeconds(30)).build(), clock);
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        enroll(rp, pair, WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                .userName("alice").userDisplayName("Alice").build());
        var prepared = assertInstanceOf(WebAuthnAuthenticationRequestResult.Prepared.class,
                rp.beginReauthenticationResult(HANDLE, "transfer", BINDING_TEXT));
        byte[] response = assertionJson(pair.getPrivate(), challenge(prepared), 1);
        int beforeVersion = store.version;
        int beforeCommits = store.commits;
        int beforeReads = store.reads;
        switch (outcome) {
            case UNAVAILABLE -> store.nextCommit = WebAuthnStoreCommitResult.UNAVAILABLE;
            case UNKNOWN_NO_EFFECT -> store.nextCommit = WebAuthnStoreCommitResult.UNKNOWN;
            case UNKNOWN_APPLIED -> store.unknownAfterCommit = true;
            case RECONCILIATION_EXPIRY -> store.afterCommit = () -> {
                store.source.advance(Duration.ofSeconds(31)); clock.advance(Duration.ofSeconds(31));
            };
            case RECONCILIATION_RECOVERY -> store.afterCommit = () -> allowed.set(false);
            case CANCELLED -> Thread.currentThread().interrupt();
            case SUCCEEDED, REJECTED_CONTEXT -> { }
        }
        WebAuthnReauthenticationResult result;
        try {
            result = rp.completeReauthenticationResult(HANDLE,
                    outcome == CheckedOutcome.REJECTED_CONTEXT ? "other-action" : "transfer",
                    prepared.getRequest().getCeremonyId(), response, BINDING_TEXT);
            if (outcome == CheckedOutcome.CANCELLED) assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            if (outcome == CheckedOutcome.CANCELLED) assertTrue(Thread.interrupted());
        }
        boolean committed = switch (outcome) {
            case SUCCEEDED, UNKNOWN_APPLIED, RECONCILIATION_EXPIRY,
                    RECONCILIATION_RECOVERY -> true;
            case REJECTED_CONTEXT, UNAVAILABLE, UNKNOWN_NO_EFFECT, CANCELLED -> false;
        };
        assertEquals(outcome == CheckedOutcome.CANCELLED || outcome == CheckedOutcome.REJECTED_CONTEXT ? 0 : 1, store.commits - beforeCommits);
        assertEquals(committed ? 2 : 0, store.version - beforeVersion);
        if (outcome == CheckedOutcome.CANCELLED) assertEquals(beforeReads, store.reads);
        switch (outcome) {
            case SUCCEEDED -> assertEquals(prepared.getRequest().getCeremonyId(),
                    assertInstanceOf(WebAuthnReauthenticationResult.Succeeded.class, result)
                            .getReauthentication().getCeremonyId());
            case REJECTED_CONTEXT -> assertEquals(WebAuthnRejectionReason.CEREMONY_MISMATCH,
                    assertInstanceOf(WebAuthnReauthenticationResult.Rejected.class, result).getReason());
            case UNAVAILABLE, CANCELLED -> assertInstanceOf(WebAuthnReauthenticationResult.Unavailable.class, result);
            case UNKNOWN_NO_EFFECT, UNKNOWN_APPLIED -> assertInstanceOf(WebAuthnReauthenticationResult.Indeterminate.class, result);
            case RECONCILIATION_EXPIRY, RECONCILIATION_RECOVERY ->
                    assertInstanceOf(WebAuthnReauthenticationResult.ReconciliationRequired.class, result);
        }
        if (outcome != CheckedOutcome.SUCCEEDED) {
            assertFalse(result instanceof WebAuthnReauthenticationResult.Succeeded);
            for (var method : result.getClass().getMethods())
                assertFalse(method.getReturnType() == WebAuthnReauthentication.class);
        }
        if (outcome == CheckedOutcome.REJECTED_CONTEXT)
            assertInstanceOf(WebAuthnReauthenticationResult.Succeeded.class,
                    rp.completeReauthenticationResult(HANDLE, "transfer", prepared.getRequest().getCeremonyId(),
                            response, BINDING_TEXT));
        // A deliberate fresh replay control proves physical consumption; it is not retry advice.
        if (committed && outcome != CheckedOutcome.RECONCILIATION_RECOVERY) {
            int committedCalls = store.commits;
            assertInstanceOf(WebAuthnReauthenticationResult.Rejected.class,
                    rp.completeReauthenticationResult(HANDLE, "transfer", prepared.getRequest().getCeremonyId(),
                            response, BINDING_TEXT));
            assertEquals(committedCalls, store.commits);
        }
    }

    private enum CheckedOutcome {
        SUCCEEDED, REJECTED_CONTEXT, UNAVAILABLE, UNKNOWN_NO_EFFECT, UNKNOWN_APPLIED,
        RECONCILIATION_EXPIRY, RECONCILIATION_RECOVERY, CANCELLED
    }

    private static @NonNull String challenge(WebAuthnAuthenticationRequestResult.@NonNull Prepared prepared) {
        return prepared.getRequest().getPublicKeyOptions().find("challenge")
                .filter(JsonString.class::isInstance).map(JsonString.class::cast)
                .map(JsonString::getValue).orElseThrow();
    }

    private static @NonNull String challenge(@NonNull WebAuthnBrowserRequest request) {
        return request.getPublicKeyOptions().find("challenge")
                .filter(JsonString.class::isInstance).map(JsonString.class::cast)
                .map(JsonString::getValue).orElseThrow();
    }

    private static @NonNull WebAuthnBrowserRequest beginEnrollment(@NonNull WebAuthnRelyingParty rp) {
        return assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
                rp.beginRegistrationResult(WebAuthnRegistrationOptions.withUserHandle(HANDLE)
                        .userName("alice").userDisplayName("Alice").build(), BINDING_TEXT)).getRequest();
    }

    /** Replaces the trailing clientExtensionResults member, or removes it for {@link #ABSENT_RESULTS}. */
    private static byte @NonNull [] withResults(byte @NonNull [] response, @NonNull String results) {
        String body = new String(response, StandardCharsets.UTF_8);
        String head = body.substring(0, body.lastIndexOf(",\"clientExtensionResults\":"));
        return json(head + (results.equals(ABSENT_RESULTS) ? "}" : ",\"clientExtensionResults\":" + results + "}"));
    }

    private static void enroll(@NonNull WebAuthnRelyingParty rp, @NonNull KeyPair pair,
            @NonNull WebAuthnRegistrationOptions options) throws Exception {
        var started = assertInstanceOf(WebAuthnRegistrationRequestResult.Prepared.class,
                rp.beginRegistrationResult(options, BINDING_TEXT));
        assertInstanceOf(WebAuthnRegistrationResult.Succeeded.class,
                rp.completeRegistrationResult(started.getRequest().getCeremonyId(),
                        registrationJson(pair, started.getRequest().getPublicKeyOptions()
                                .find("challenge").filter(JsonString.class::isInstance).map(JsonString.class::cast).map(JsonString::getValue).orElseThrow()), BINDING_TEXT));
    }

    private static @NonNull WebAuthnRelyingParty relyingParty(@NonNull WebAuthnStore store,
            @NonNull WebAuthnRecoveryGate gate) {
        return relyingParty(store, gate, WebAuthnSettings.builder().build(), CLOCK);
    }

    private static @NonNull WebAuthnRelyingParty relyingParty(@NonNull WebAuthnStore store,
            @NonNull WebAuthnRecoveryGate gate, @NonNull WebAuthnSettings settings,
            @NonNull Clock clock) {
        return WebAuthnRelyingParty.withRelyingPartyId(RP).relyingPartyName("Example")
                .allowedOrigins(Set.of(ORIGIN)).credentialNamespace(NAMESPACE)
                .store(store).stateSealer(sealer()).recoveryGate(gate).settings(settings)
                .clockForTesting(clock).build();
    }

    private static WebAuthnRelyingParty.@NonNull Builder configuredBuilder() {
        return WebAuthnRelyingParty.withRelyingPartyId(RP).relyingPartyName("Example")
                .allowedOrigins(Set.of(ORIGIN)).credentialNamespace(NAMESPACE)
                .store(new MemoryStore())
                .stateSealer(sealer()).recoveryGate(ADMIT);
    }

    private static @NonNull StateSealer sealer() {
        byte[] material = filled(1);
        return StateSealer.withActiveKey(SealingKey.fromBase64("k",
                Base64.getEncoder().encodeToString(material))).clock(CLOCK).build();
    }

    private static byte @NonNull [] registrationJson(@NonNull KeyPair pair,
            @NonNull String challenge) {
        return registrationJson(pair, challenge, AAGUID);
    }

    private static byte @NonNull [] registrationJson(@NonNull KeyPair pair,
            @NonNull String challenge, byte @NonNull [] aaguid) {
        byte[] auth = registrationAuth(pair, aaguid);
        String id = Base64Url.encode(CREDENTIAL_ID);
        return json("{\"id\":\"" + id + "\",\"rawId\":\"" + id
                + "\",\"type\":\"public-key\",\"response\":{\"clientDataJSON\":\""
                + Base64Url.encode(clientJson("webauthn.create", challenge))
                + "\",\"authenticatorData\":\"" + Base64Url.encode(auth)
                + "\",\"attestationObject\":\"" + Base64Url.encode(attestation(auth))
                + "\",\"publicKeyAlgorithm\":-8,\"transports\":[\"usb\"]},"
                + "\"clientExtensionResults\":{\"credProps\":{\"rk\":true}}}");
    }

    private static byte @NonNull [] assertionJson(@NonNull PrivateKey key,
            @NonNull String challenge, long counter) throws Exception {
        return assertionJson(key, challenge, assertionAuth(counter));
    }

    private static byte @NonNull [] assertionJson(@NonNull PrivateKey key,
            @NonNull String challenge, byte @NonNull [] auth) throws Exception {
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(key);
        signer.update(auth);
        signer.update(hash(clientJson("webauthn.get", challenge)));
        String id = Base64Url.encode(CREDENTIAL_ID);
        return json("{\"id\":\"" + id + "\",\"rawId\":\"" + id
                + "\",\"type\":\"public-key\",\"response\":{\"clientDataJSON\":\""
                + Base64Url.encode(clientJson("webauthn.get", challenge))
                + "\",\"authenticatorData\":\"" + Base64Url.encode(auth)
                + "\",\"signature\":\"" + Base64Url.encode(signer.sign())
                + "\",\"userHandle\":\"" + Base64Url.encode(HANDLE)
                + "\"},\"clientExtensionResults\":{}}");
    }

    private static byte @NonNull [] clientJson(@NonNull String type, @NonNull String challenge) {
        return json("{\"type\":\"" + type + "\",\"challenge\":\"" + challenge
                + "\",\"origin\":\"" + ORIGIN + "\",\"crossOrigin\":false}");
    }

    private static byte @NonNull [] registrationAuth(@NonNull KeyPair pair) {
        return registrationAuth(pair, AAGUID);
    }

    private static byte @NonNull [] registrationAuth(@NonNull KeyPair pair, byte @NonNull [] aaguid) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(hash(RP.getBytes(StandardCharsets.US_ASCII)));
        out.write(0x45); out.writeBytes(new byte[4]); out.writeBytes(aaguid);
        out.write(0); out.write(CREDENTIAL_ID.length); out.writeBytes(CREDENTIAL_ID);
        out.writeBytes(edKey(pair));
        return out.toByteArray();
    }

    private static byte @NonNull [] assertionAuth(long counter) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(hash(RP.getBytes(StandardCharsets.US_ASCII))); out.write(0x05);
        out.write((int) (counter >>> 24)); out.write((int) (counter >>> 16));
        out.write((int) (counter >>> 8)); out.write((int) counter);
        return out.toByteArray();
    }

    private static byte @NonNull [] attestation(byte @NonNull [] auth) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0xa3); text(out, "fmt"); text(out, "none");
        text(out, "authData"); bytes(out, auth); text(out, "attStmt"); out.write(0xa0);
        return out.toByteArray();
    }

    private static byte @NonNull [] edKey(@NonNull KeyPair pair) {
        byte[] spki = pair.getPublic().getEncoded();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0xa4); out.write(1); out.write(1); out.write(3); out.write(0x27);
        out.write(0x20); out.write(6); out.write(0x21); out.write(0x58); out.write(32);
        out.writeBytes(Arrays.copyOfRange(spki, spki.length - 32, spki.length));
        return out.toByteArray();
    }

    private static void text(@NonNull ByteArrayOutputStream out, @NonNull String value) {
        byte[] bytes = value.getBytes(StandardCharsets.US_ASCII);
        out.write(0x60 | bytes.length); out.writeBytes(bytes);
    }
    private static void bytes(@NonNull ByteArrayOutputStream out, byte @NonNull [] value) {
        if (value.length < 24) out.write(0x40 | value.length);
        else if (value.length < 256) { out.write(0x58); out.write(value.length); }
        else { out.write(0x59); out.write(value.length >>> 8); out.write(value.length); }
        out.writeBytes(value);
    }
    private static byte @NonNull [] hash(byte @NonNull [] input) {
        try { return MessageDigest.getInstance("SHA-256").digest(input); }
        catch (java.security.NoSuchAlgorithmException exception) { throw new IllegalStateException(exception); }
    }
    private static byte @NonNull [] json(@NonNull String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
    private static byte @NonNull [] filled(int first) {
        byte[] result = new byte[32];
        for (int i = 0; i < result.length; i++) result[i] = (byte) (first + i);
        return result;
    }

    private static final class MemoryStore implements WebAuthnStore {
        private final @NonNull ScriptedWebAuthnStore source=new ScriptedWebAuthnStore(CLOCK.instant());
        private int version;
        private int reads;
        private int commits;
        private boolean unknownAfterCommit;
        private @Nullable WebAuthnStoreCommitResult nextCommit;
        private @Nullable Runnable afterCommit;
        private @Nullable Runnable afterRead;
        @Override public synchronized @NonNull WebAuthnStoreReadResult read(
                @NonNull Set<@NonNull WebAuthnStoreKey> keys,@NonNull Duration remainingBudget){
            this.reads++;WebAuthnStoreReadResult result=this.source.read(keys,remainingBudget);
            Runnable action=this.afterRead;this.afterRead=null;if(action!=null)action.run();
            return result;
        }
        @Override public synchronized @NonNull WebAuthnStoreCommitReceipt compareAndCommit(
                @NonNull WebAuthnStoreWrite write,@NonNull Duration remainingBudget){
            this.commits++;
            WebAuthnStoreCommitResult forced=this.nextCommit;this.nextCommit=null;
            if(forced!=null)return forced==WebAuthnStoreCommitResult.UNKNOWN?WebAuthnStoreCommitReceipt.unknownInstance():WebAuthnStoreCommitReceipt.fromRefusal(forced);
            WebAuthnStoreCommitReceipt result=this.source.compareAndCommit(write,remainingBudget);
            if(result.getStatus()==WebAuthnStoreCommitResult.COMMITTED)this.version+=write.getMutations().size();
            Runnable action=this.afterCommit;this.afterCommit=null;if(action!=null)action.run();
            if(this.unknownAfterCommit){this.unknownAfterCommit=false;return WebAuthnStoreCommitReceipt.unknownInstance();}
            return result;
        }
    }
}
