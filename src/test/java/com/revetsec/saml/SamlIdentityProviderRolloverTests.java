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

import com.revetsec.testing.RewindableClock;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

final class SamlIdentityProviderRolloverTests {
    private static final String ENTITY = "https://idp.scripted-idp.test/";
    private static final Instant NOW = Instant.parse("2026-09-01T00:01:00Z");
    private static final Clock PARSE_CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final String RSA = "idp-rsa-2048.crt", EC = "idp-ec-p256.crt";
    private static final String WEAK = "negative-rsa-1024-cert.pem";

    @Test void signedMessagesUseOnlyTheCurrentKeysAndRequestsUseTheNewEndpoint() throws Exception {
        var clock = RewindableClock.fromInstant(NOW);
        var manager = manager(clock);
        var sp = sp(clock, new SamlObserver() { });
        assertTrue(manager.getCurrent().isEmpty());
        assertEquals(SamlIdentityProviderRollover.Update.INSTALLED, manager.replaceApprovedMetadata(descriptor(RSA, null), NOW));
        var old = manager.getCurrent().orElseThrow();
        var rsa = SamlIndependentFixtureTests.message("case1-response-assertion-rsa-sha256");
        var ec = SamlIndependentFixtureTests.message("case3-assertion-ecdsa-p256");
        assertInstanceOf(SamlAuthenticationResult.Succeeded.class, sp.completeUnsolicitedAuthenticationResult(rsa, old));
        assertInstanceOf(SamlAuthenticationResult.Rejected.class, sp.completeUnsolicitedAuthenticationResult(ec, old));
        clock.advance(Duration.ofSeconds(1));
        assertEquals(SamlIdentityProviderRollover.Update.INSTALLED,
                manager.replaceApprovedMetadata(descriptor(EC, null), clock.instant()));
        var current = manager.getCurrent().orElseThrow();
        assertInstanceOf(SamlAuthenticationRequestResult.Unavailable.class, sp.beginAuthenticationResult(old));
        assertInstanceOf(SamlAuthenticationResult.Unavailable.class, sp.completeUnsolicitedAuthenticationResult(rsa, old));
        var prepared = assertInstanceOf(SamlAuthenticationRequestResult.Prepared.class, sp.beginAuthenticationResult(current));
        assertEquals("/sso/" + EC, prepared.getRedirectUri().getPath());
        var rejected = assertInstanceOf(SamlAuthenticationResult.Rejected.class, sp.completeUnsolicitedAuthenticationResult(rsa, current));
        assertEquals(SamlAuthenticationResult.Reason.SIGNATURE, rejected.getReason());
        assertInstanceOf(SamlAuthenticationResult.Succeeded.class, sp.completeUnsolicitedAuthenticationResult(ec, current));
    }

    @Test void acquisitionAgeMetadataExpiryAndClockRollbackWithholdCachedConnections() throws Exception {
        var clock = RewindableClock.fromInstant(NOW);
        var manager = manager(clock);
        var undated = descriptor(RSA, null);
        assertEquals(SamlIdentityProviderRollover.Update.REJECTED, manager.replaceApprovedMetadata(undated, NOW.minusSeconds(60)));
        assertEquals(SamlIdentityProviderRollover.Update.REJECTED, manager.replaceApprovedMetadata(undated, NOW.plusSeconds(1)));
        assertEquals(SamlIdentityProviderRollover.Update.INSTALLED, manager.replaceApprovedMetadata(undated, NOW.minusSeconds(59)));
        assertEquals(NOW.plusSeconds(1), manager.getRefreshAt().orElseThrow());
        var old = manager.getCurrent().orElseThrow();
        clock.advance(Duration.ofSeconds(1));
        assertTrue(manager.getCurrent().isEmpty());
        clock.set(NOW);
        assertTrue(manager.getCurrent().isEmpty());
        assertEquals(SamlIdentityProviderRollover.Update.UNAVAILABLE, manager.replaceApprovedMetadata(undated, NOW));
        clock.set(NOW.plusSeconds(2));
        var dated = descriptor(EC, NOW.plusSeconds(4));
        assertEquals(SamlIdentityProviderRollover.Update.INSTALLED, manager.replaceApprovedMetadata(dated, clock.instant()));
        assertEquals(NOW.plusSeconds(4), manager.getRefreshAt().orElseThrow());
        var current = manager.getCurrent().orElseThrow();
        for (Instant stale : new Instant[]{NOW, NOW.plusSeconds(2)})
            assertEquals(SamlIdentityProviderRollover.Update.REJECTED, manager.replaceApprovedMetadata(undated, stale));
        assertSame(current, manager.getCurrent().orElseThrow());
        clock.set(NOW.plusSeconds(4));
        var sp = sp(clock, new SamlObserver() { });
        assertInstanceOf(SamlAuthenticationRequestResult.Unavailable.class, sp.beginAuthenticationResult(current));
        assertInstanceOf(SamlAuthenticationRequestResult.Unavailable.class, sp.beginPostAuthenticationResult(old));
        assertTrue(manager.getCurrent().isEmpty());
    }

    @Test void dueCacheRefreshKeepsCurrentConnectionAndRejectedReplacementKeepsItsSchedule() throws Exception {
        var clock = RewindableClock.fromInstant(NOW);
        var manager = manager(clock);
        assertTrue(manager.getRefreshAt().isEmpty());
        var metadata = descriptor(RSA, null, "", false, "PT15S");
        assertEquals(SamlIdentityProviderRollover.Update.INSTALLED,
                manager.replaceApprovedMetadata(metadata, NOW.minusSeconds(10)));
        Instant due = NOW.plusSeconds(5);
        assertEquals(due, manager.getRefreshAt().orElseThrow());
        clock.set(due);
        assertTrue(manager.getCurrent().isPresent());
        assertEquals(SamlIdentityProviderRollover.Update.REJECTED,
                manager.replaceApprovedMetadata(metadata, NOW.minusSeconds(10)));
        assertEquals(due, manager.getRefreshAt().orElseThrow());
        assertEquals(SamlIdentityProviderRollover.Update.INSTALLED,
                manager.replaceApprovedMetadata(descriptor(EC, due.plusSeconds(2), "", false, "PT15S"), due));
        assertEquals(due.plusSeconds(2), manager.getRefreshAt().orElseThrow());
        clock.advance(Duration.ofSeconds(2));
        assertTrue(manager.getCurrent().isEmpty());
    }

    @Test void aReplacementWithAnUnusableKeyKeepsTheOldConnection() throws Exception {
        var clock = RewindableClock.fromInstant(NOW);
        var manager = manager(clock);
        assertEquals(SamlIdentityProviderRollover.Update.INSTALLED,
                manager.replaceApprovedMetadata(descriptor(RSA, null), NOW));
        var current = manager.getCurrent().orElseThrow();
        clock.advance(Duration.ofSeconds(1));
        assertEquals(SamlIdentityProviderRollover.Update.REJECTED,
                manager.replaceApprovedMetadata(descriptor(WEAK, null), clock.instant()));
        assertSame(current, manager.getCurrent().orElseThrow());
        assertInstanceOf(SamlAuthenticationRequestResult.Prepared.class,
                sp(clock, new SamlObserver() { }).beginAuthenticationResult(current));
    }

    @Test void configurationAndClockFailuresReleaseNoSnapshot() throws Exception {
        var wrong = SamlIdentityProviderRollover.fromConnection("fixture", "different-entity", Duration.ofHours(1), PARSE_CLOCK);
        var metadata = descriptor(RSA, null);
        assertEquals(SamlIdentityProviderRollover.Update.REJECTED, wrong.replaceApprovedMetadata(metadata, NOW));
        assertTrue(wrong.getCurrent().isEmpty());
        var fail = new AtomicBoolean();
        InstantSource source = () -> {
            if (fail.get()) throw new IllegalStateException("fixture time unavailable");
            return NOW;
        };
        var clock = source.withZone(ZoneOffset.UTC);
        var manager = manager(clock);
        assertEquals(SamlIdentityProviderRollover.Update.INSTALLED, manager.replaceApprovedMetadata(metadata, NOW));
        var old = manager.getCurrent().orElseThrow();
        fail.set(true);
        assertTrue(manager.getCurrent().isEmpty());
        assertEquals(SamlIdentityProviderRollover.Update.UNAVAILABLE, manager.replaceApprovedMetadata(metadata, NOW));
        assertInstanceOf(SamlAuthenticationRequestResult.Unavailable.class,
                sp(PARSE_CLOCK, new SamlObserver() { }).beginAuthenticationResult(old));
        fail.set(false);
        assertSame(old, manager.getCurrent().orElseThrow());
    }

    @Test void constructionRejectsUnusableIdentifiersAndNonPositiveAcquisitionAges() {
        Duration hour = Duration.ofHours(1);
        // Each identifier is nonempty, well-formed text of at most 256 or 2048 UTF-16 units; the age must be positive.
        for (String connection : List.of("", "c".repeat(257), "lone\uD800surrogate"))
            assertThrows(IllegalArgumentException.class,
                    () -> SamlIdentityProviderRollover.fromConnection(connection, ENTITY, hour, PARSE_CLOCK));
        for (String entity : List.of("", "e".repeat(2_049), "lone\uDC00surrogate"))
            assertThrows(IllegalArgumentException.class,
                    () -> SamlIdentityProviderRollover.fromConnection("fixture", entity, hour, PARSE_CLOCK));
        for (Duration age : List.of(Duration.ZERO, Duration.ofNanos(-1)))
            assertThrows(IllegalArgumentException.class,
                    () -> SamlIdentityProviderRollover.fromConnection("fixture", ENTITY, age, PARSE_CLOCK));
        var widest = SamlIdentityProviderRollover.fromConnection("c".repeat(256), "e".repeat(2_048), Duration.ofNanos(1), PARSE_CLOCK);
        assertTrue(widest.getCurrent().isEmpty());
    }

    @Test void concurrentRefreshesKeepTheLatestApprovedMetadata() throws Exception {
        var manager = manager(PARSE_CLOCK);
        var earlier = descriptor(RSA, null);
        var later = descriptor(EC, null);
        var start = new CyclicBarrier(2);
        var worker = Executors.newSingleThreadExecutor();
        try {
            var older = worker.submit(() -> {
                start.await(10, TimeUnit.SECONDS);
                return manager.replaceApprovedMetadata(earlier, NOW.minusSeconds(1));
            });
            start.await(10, TimeUnit.SECONDS);
            assertEquals(SamlIdentityProviderRollover.Update.INSTALLED, manager.replaceApprovedMetadata(later, NOW));
            assertNotEquals(SamlIdentityProviderRollover.Update.UNAVAILABLE, older.get(10, TimeUnit.SECONDS));
            var prepared = assertInstanceOf(SamlAuthenticationRequestResult.Prepared.class,
                    sp(PARSE_CLOCK, new SamlObserver() { }).beginAuthenticationResult(manager.getCurrent().orElseThrow()));
            assertEquals("/sso/" + EC, prepared.getRedirectUri().getPath());
        } finally { worker.shutdownNow(); }
    }

    @Test void fixedPolicySurvivesCallerChangesAndAppliesToEachReplacement() throws Exception {
        var modes = EnumSet.of(SamlCompatibilityMode.UNSOLICITED_RESPONSES, SamlCompatibilityMode.AES_CBC_ENCRYPTION);
        var scopes = new ArrayList<>(List.of("local.example"));
        var builder = SamlRolloverPolicy.builder().requireSignedAssertions(true).requireSignedAuthnRequests(true)
                .compatibility(modes).authorizedIdentifierScopes(scopes);
        modes.clear();
        scopes.clear();
        var policy = builder.build();
        var reset = builder.requireSignedAssertions(null).requireSignedAuthnRequests(null)
                .compatibility(null).authorizedIdentifierScopes(null).build();
        assertTrue(reset.getAuthorizedIdentifierScopes().isEmpty());
        assertTrue(reset.getCompatibility().isEmpty());
        assertFalse(reset.isSignedAssertionRequired());
        assertFalse(reset.isSignedAuthnRequestRequired());

        var clock = RewindableClock.fromInstant(NOW);
        var manager = SamlIdentityProviderRollover.fromConnection("fixture", ENTITY, Duration.ofMinutes(1), clock, policy);
        for (String cert : List.of(RSA, EC)) {
            assertEquals(SamlIdentityProviderRollover.Update.INSTALLED, manager.replaceApprovedMetadata(descriptor(cert, null), clock.instant()));
            var current = manager.getCurrent().orElseThrow();
            assertTrue(current.wantAuthnRequestsSigned());
            assertTrue(current.requireSignedAssertions());
            assertTrue(current.allowUnsolicitedResponses());
            assertTrue(current.allowAesCbcEncryption());
            assertFalse(current.allowSha1Signatures());
            assertEquals(List.of("local.example"), current.authorizedIdentifierScopes());
            assertEquals("/sso/" + cert, java.util.Objects.requireNonNull(current.redirectSingleSignOnService()).getPath());
            clock.advance(Duration.ofSeconds(1));
        }
        assertThrows(IllegalStateException.class,
                () -> SamlRolloverPolicy.builder().authorizedIdentifierScopes(List.of("*")).build());
    }

    @Test void defaultPolicyFollowsApprovedScopesAndSigningRequirementsAndEmptyOverrideClearsScopes() throws Exception {
        var clock = RewindableClock.fromInstant(NOW);
        var manager = SamlIdentityProviderRollover.fromConnection("fixture", ENTITY, Duration.ofMinutes(1), clock);
        for (String cert : List.of(RSA, EC)) {
            boolean signingRequired = cert.equals(EC);
            var metadata = descriptor(cert, null, "", signingRequired);
            assertEquals(SamlIdentityProviderRollover.Update.INSTALLED, manager.replaceApprovedMetadata(metadata, clock.instant()));
            var current = manager.getCurrent().orElseThrow();
            assertEquals(signingRequired, current.wantAuthnRequestsSigned());
            assertEquals(List.of(cert + ".example"), current.authorizedIdentifierScopes());
            assertFalse(current.requireSignedAssertions());
            assertFalse(current.allowAesCbcEncryption());
            assertFalse(current.allowUnsolicitedResponses());
            clock.advance(Duration.ofSeconds(1));
        }
        var explicitEmpty = SamlRolloverPolicy.builder().authorizedIdentifierScopes(List.of()).build();
        assertEquals(List.of(), explicitEmpty.getAuthorizedIdentifierScopes().orElseThrow());
        var noScopes = SamlIdentityProviderRollover.fromConnection("fixture", ENTITY, Duration.ofMinutes(1), clock, explicitEmpty);
        assertEquals(SamlIdentityProviderRollover.Update.INSTALLED, noScopes.replaceApprovedMetadata(descriptor(RSA, null), clock.instant()));
        assertTrue(noScopes.getCurrent().orElseThrow().authorizedIdentifierScopes().isEmpty());
    }

    @Test void replacementWhileSuccessfulVerificationIsInFlightWithholdsTheResult() throws Exception {
        var clock = RewindableClock.fromInstant(NOW);
        var manager = manager(clock);
        assertEquals(SamlIdentityProviderRollover.Update.INSTALLED, manager.replaceApprovedMetadata(descriptor(RSA, null), NOW));
        var old = manager.getCurrent().orElseThrow();
        var newMetadata = descriptor(EC, null);
        var verified = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var sp = sp(clock, new SamlObserver() {
            @Override public void didHandleOperation(@NonNull Operation operation, @NonNull Outcome outcome, @NonNull Duration elapsed) {
                if (operation == Operation.COMPLETE_UNSOLICITED_AUTHENTICATION && outcome == Outcome.SUCCEEDED) {
                    verified.countDown();
                    try { release.await(10, TimeUnit.SECONDS); }
                    catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
                }
            }
        });
        var rsa = SamlIndependentFixtureTests.message("case1-response-assertion-rsa-sha256");
        var worker = Executors.newSingleThreadExecutor();
        try {
            var result = worker.submit(() -> sp.completeUnsolicitedAuthenticationResult(rsa, old));
            assertTrue(verified.await(10, TimeUnit.SECONDS));
            clock.advance(Duration.ofSeconds(1));
            assertEquals(SamlIdentityProviderRollover.Update.INSTALLED, manager.replaceApprovedMetadata(newMetadata, clock.instant()));
            release.countDown();
            assertInstanceOf(SamlAuthenticationResult.Indeterminate.class, result.get(10, TimeUnit.SECONDS));
        } finally { release.countDown(); worker.shutdownNow(); }
    }

    private static @NonNull SamlIdentityProviderRollover manager(@NonNull Clock clock) {
        return SamlIdentityProviderRollover.fromConnection("fixture", ENTITY, Duration.ofMinutes(1), clock,
                SamlRolloverPolicy.builder().compatibility(Set.of(SamlCompatibilityMode.UNSOLICITED_RESPONSES)).build());
    }

    private static @NonNull SamlServiceProvider sp(@NonNull Clock clock, @NonNull SamlObserver observer) {
        return SamlServiceProvider.withEntityId("https://sp.test/Selftest")
                .assertionConsumerServiceUrl(URI.create("https://sp.test/acs"))
                .replayCache(InMemorySamlReplayCache.fromLimit(clock, 32)).clock(clock).observer(observer).build();
    }

    private static @NonNull SamlIdentityProviderMetadata descriptor(@NonNull String certificate, @Nullable Instant expiry) throws Exception {
        return descriptor(certificate, expiry, "");
    }

    private static @NonNull SamlIdentityProviderMetadata descriptor(@NonNull String certificate,
            @Nullable Instant expiry, @NonNull String query) throws Exception {
        return descriptor(certificate, expiry, query, false);
    }

    private static @NonNull SamlIdentityProviderMetadata descriptor(@NonNull String certificate, @Nullable Instant expiry,
            @NonNull String query, boolean signedRequests) throws Exception {
        return descriptor(certificate, expiry, query, signedRequests, null);
    }

    private static @NonNull SamlIdentityProviderMetadata descriptor(@NonNull String certificate, @Nullable Instant expiry,
            @NonNull String query, boolean signedRequests, @Nullable String cacheDuration) throws Exception {
        String der = (certificate.equals(WEAK) ? SamlMetadataFreshnessTests.resource(certificate)
                : SamlIndependentFixtureTests.resource("keys/" + certificate))
                .replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", "").trim();
        String xml = "<EntityDescriptor xmlns='urn:oasis:names:tc:SAML:2.0:metadata' entityID='" + ENTITY + "'"
                + (expiry == null ? "" : " validUntil='" + expiry + "'")
                + (cacheDuration == null ? "" : " cacheDuration='" + cacheDuration + "'") + ">"
                + "<IDPSSODescriptor protocolSupportEnumeration='urn:oasis:names:tc:SAML:2.0:protocol' WantAuthnRequestsSigned='" + signedRequests + "'>"
                + "<Extensions><Scope xmlns='urn:mace:shibboleth:metadata:1.0' regexp='false'>" + certificate + ".example</Scope></Extensions>"
                + "<KeyDescriptor use='signing'><KeyInfo xmlns='http://www.w3.org/2000/09/xmldsig#'><X509Data>"
                + "<X509Certificate>" + der + "</X509Certificate></X509Data></KeyInfo></KeyDescriptor>"
                + "<SingleSignOnService Binding='urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect'"
                + " Location='https://idp.scripted-idp.test/sso/" + certificate + query + "'/></IDPSSODescriptor></EntityDescriptor>";
        return assertInstanceOf(SamlIdentityProviderMetadataResult.Parsed.class,
                SamlIdentityProviderMetadata.fromXmlResult(xml.getBytes(StandardCharsets.UTF_8), ENTITY, PARSE_CLOCK)).getMetadata();
    }
}
