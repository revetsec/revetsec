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

import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static com.revetsec.saml.SamlPostLogoutTests.NAME;
import static com.revetsec.saml.SamlPostLogoutTests.acceptLogout;
import static com.revetsec.saml.SamlPostLogoutTests.counting;
import static com.revetsec.saml.SamlPostLogoutTests.request;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/** IdP-initiated LogoutRequests whose subject is an EncryptedID, over the Redirect and POST bindings. */
final class SamlEncryptedLogoutTests {
    private static final @NonNull String ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion";
    private static final @NonNull String XSI = "http://www.w3.org/2001/XMLSchema-instance";
    private static final @NonNull String PLAIN = standalone(NAME);
    private static final @NonNull List<@NonNull String> REJECTED_EVENTS =
            List.of("will:ACCEPT_LOGOUT_REQUEST", "did:ACCEPT_LOGOUT_REQUEST:REJECTED");

    @Test void encryptedNameIdReleasesTheSameSubjectAndSessionsAsAPlainOne() throws Exception {
        KeyPair key = SamlPostLogoutTests.rsa();
        SamlCredential decryption = decryptionCredential();
        SamlServiceProvider sp = provider(key, InMemorySamlReplayCache.fromLimit(SamlPostLogoutTests.CLOCK, 256),
                List.of(decryption));
        SamlIdentityProvider idp = identityProvider(key, Set.of());
        String inline = encryptedId(PLAIN, decryption, false);
        int keyStart = inline.indexOf("<xenc:EncryptedKey>");
        int keyEnd = inline.indexOf("</xenc:EncryptedKey>") + "</xenc:EncryptedKey>".length();
        String sibling = inline.substring(0, keyStart) + inline.substring(keyEnd).replace("</a:EncryptedID>",
                inline.substring(keyStart, keyEnd) + "</a:EncryptedID>");
        Map<String, String> layouts = new LinkedHashMap<>();
        layouts.put("inline", inline);
        layouts.put("sibling", sibling.replace("<ds:KeyInfo></ds:KeyInfo>", ""));
        layouts.put("referenced", SamlDecryptionBudgetTests.referenced(
                inline.replace("EncryptedID", "EncryptedAssertion"), 8).replace("EncryptedAssertion", "EncryptedID"));
        for (boolean usePost : List.of(true, false)) {
            SamlLogoutRequest plain = accepted(acceptLogout(sp, idp, request("_plain-" + usePost), key, usePost));
            for (Map.Entry<String, String> layout : layouts.entrySet()) {
                SamlLogoutRequest encrypted = accepted(acceptLogout(sp, idp,
                        withSubject("_" + layout.getKey() + "-" + usePost, layout.getValue()), key, usePost));
                assertEquals(fields(plain), fields(encrypted), layout.getKey());
                assertFalse(encrypted.toString().contains("alice"));
                assertInstanceOf(SamlLogoutResponseRedirectResult.Prepared.class,
                        sp.respondToLogoutRequestResult(encrypted, idp, SamlLogoutStatus.SUCCESS));
                assertInstanceOf(SamlLogoutResponsePostResult.Prepared.class,
                        sp.respondToPostLogoutRequestResult(encrypted, idp, SamlLogoutStatus.SUCCESS));
            }
        }
    }

    @Test void aServiceProviderWithoutADecryptionKeyRefusesWithoutSpendingTheRequest() throws Exception {
        KeyPair key = SamlPostLogoutTests.rsa();
        AtomicInteger admissions = new AtomicInteger();
        SamlServiceProvider sp = provider(key, counting(admissions), List.of());
        for (boolean usePost : List.of(true, false))
            assertRejected(acceptLogout(sp, identityProvider(key, Set.of()), withSubject("_no-key-" + usePost,
                    encryptedId(PLAIN, decryptionCredential(), false)), key, usePost), "no key");
        assertEquals(0, admissions.get());
        for (boolean usePost : List.of(true, false))
            accepted(acceptLogout(sp, identityProvider(key, Set.of()), request("_plain-" + usePost), key, usePost));
    }

    @Test void cbcNeedsTheIdentityProviderOptIn() throws Exception {
        KeyPair key = SamlPostLogoutTests.rsa();
        SamlCredential decryption = decryptionCredential();
        SamlServiceProvider sp = provider(key, InMemorySamlReplayCache.fromLimit(SamlPostLogoutTests.CLOCK, 256),
                List.of(decryption));
        for (boolean usePost : List.of(true, false)) {
            assertRejected(acceptLogout(sp, identityProvider(key, Set.of()), withSubject("_cbc-default-" + usePost,
                    encryptedId(PLAIN, decryption, true)), key, usePost), "CBC by default");
            SamlLogoutRequest opted = accepted(acceptLogout(sp,
                    identityProvider(key, Set.of(SamlCompatibilityMode.AES_CBC_ENCRYPTION)),
                    withSubject("_cbc-opted-" + usePost, encryptedId(PLAIN, decryption, true)), key, usePost));
            assertEquals("alice", opted.getNameId().getValue());
        }
    }

    @TestFactory @NonNull List<@NonNull DynamicTest> ambiguousOrMisshapenSubjectsAreRefusedBeforeReplayAdmission()
            throws Exception {
        String encrypted = encryptedId(PLAIN, decryptionCredential(), false);
        String data = encrypted.substring(encrypted.indexOf("<xenc:EncryptedData "),
                encrypted.indexOf("</a:EncryptedID>"));
        String wrappedKey = encrypted.substring(encrypted.indexOf("<xenc:EncryptedKey>"),
                encrypted.indexOf("</xenc:EncryptedKey>") + "</xenc:EncryptedKey>".length());
        String open = encrypted.substring(0, encrypted.indexOf("<xenc:EncryptedData "));
        String close = "</a:EncryptedID>";
        Map<String, String> subjects = new LinkedHashMap<>();
        subjects.put("NameID then EncryptedID", NAME + encrypted);
        subjects.put("EncryptedID then NameID", encrypted + NAME);
        subjects.put("two EncryptedIDs", encrypted + encrypted);
        subjects.put("two NameIDs", NAME + NAME);
        subjects.put("BaseID", "<a:BaseID/>");
        subjects.put("BaseID then EncryptedID", "<a:BaseID/>" + encrypted);
        subjects.put("EncryptedAssertion", encrypted.replace("EncryptedID", "EncryptedAssertion"));
        subjects.put("empty", open + close);
        subjects.put("no EncryptedData", open + wrappedKey + close);
        subjects.put("two EncryptedData", open + data + data + close);
        subjects.put("key before data", open + wrappedKey + data + close);
        subjects.put("with NameID", open + data + NAME + close);
        subjects.put("with BaseID", open + data + "<a:BaseID/>" + close);
        subjects.put("with Assertion", open + data + "<a:Assertion ID='_inner'/>" + close);
        subjects.put("with KeyInfo", open + data + "<ds:KeyInfo/>" + close);
        subjects.put("nested EncryptedID", open + encrypted + close);
        subjects.put("with text", open + data + "alice" + close);
        subjects.put("nilled", encrypted.replaceFirst("<a:EncryptedID ",
                "<a:EncryptedID xmlns:xsi='" + XSI + "' xsi:nil='true' "));
        subjects.put("retyped", encrypted.replaceFirst("<a:EncryptedID ",
                "<a:EncryptedID xmlns:xsi='" + XSI + "' xsi:type='a:NameIDType' "));
        List<DynamicTest> tests = new ArrayList<>();
        for (boolean usePost : List.of(true, false))
            for (Map.Entry<String, String> subject : subjects.entrySet())
                tests.add(DynamicTest.dynamicTest(subject.getKey() + (usePost ? ", POST" : ", Redirect"), () -> {
                    KeyPair key = SamlPostLogoutTests.rsa();
                    AtomicInteger admissions = new AtomicInteger();
                    SamlServiceProvider sp = provider(key, counting(admissions), List.of(decryptionCredential()));
                    SamlIdentityProvider idp = identityProvider(key, Set.of());
                    assertRejected(acceptLogout(sp, idp, withSubject("_shape", subject.getValue()), key, usePost),
                            subject.getKey());
                    assertEquals(0, admissions.get());
                    accepted(acceptLogout(sp, idp, withSubject("_shape", encrypted), key, usePost));
                }));
        return tests;
    }

    @Test void untrustedOrExpiredMessagesNeverReachReplayAdmission() throws Exception {
        KeyPair key = SamlPostLogoutTests.rsa();
        KeyPair attacker = SamlPostLogoutTests.rsa();
        SamlCredential decryption = decryptionCredential();
        AtomicInteger admissions = new AtomicInteger();
        SamlServiceProvider sp = provider(key, counting(admissions), List.of(decryption));
        SamlIdentityProvider idp = identityProvider(key, Set.of());
        String valid = withSubject("_untrusted", encryptedId(PLAIN, decryption, false));
        for (boolean usePost : List.of(true, false)) {
            assertRejected(acceptLogout(sp, idp, valid, attacker, usePost), "signed by another key");
            for (String changed : List.of(
                    valid.replace("Destination='" + SamlPostLogoutTests.SP_LOGOUT, "Destination='https://sp.example.test/other"),
                    valid.replace("2026-10-09T00:01:00Z", "2026-10-08T00:01:00Z"),
                    valid.replace("Version='2.0'", "Version='2.0' NotOnOrAfter='2026-10-08T23:58:00Z'"),
                    valid.replace("<a:Issuer>" + SamlPostLogoutTests.IDP, "<a:Issuer>https://attacker.example.test/idp"),
                    valid.replace("<p:SessionIndex>session-123", "<p:SessionIndex>"))) {
                assertNotEquals(valid, changed);
                assertRejected(acceptLogout(sp, idp, changed, key, usePost), changed);
            }
        }
        assertEquals(0, admissions.get());
        accepted(acceptLogout(sp, idp, valid, key, true));
        assertEquals(1, admissions.get());
    }

    @TestFactory @NonNull List<@NonNull DynamicTest> everyFailureAfterAdmissionLooksTheSame() throws Exception {
        SamlCredential decryption = decryptionCredential();
        SamlCredential unknown = SamlDecryptionBudgetTests.credential("negative-attacker-rsa-2048");
        String valid = encryptedId(PLAIN, decryption, false);
        Map<String, String> subjects = new LinkedHashMap<>();
        subjects.put("another recipient", encryptedId(PLAIN, unknown, false));
        subjects.put("damaged content", SamlDecryptionBudgetTests.damage(valid, false));
        subjects.put("damaged wrapped key", SamlDecryptionBudgetTests.damage(valid, true));
        subjects.put("damaged CBC padding", SamlDecryptionBudgetTests.damage(encryptedId(PLAIN, decryption, true), false));
        subjects.put("RSA 1.5 transport", valid.replace("http://www.w3.org/2009/xmlenc11#rsa-oaep'",
                "http://www.w3.org/2001/04/xmlenc#rsa-1_5'"));
        subjects.put("nine wrapped keys", SamlDecryptionBudgetTests.encrypt(bytes(PLAIN), decryption, 9, false)
                .replace("EncryptedAssertion", "EncryptedID"));
        Map<String, String> plaintexts = new LinkedHashMap<>();
        plaintexts.put("not XML", "alice");
        plaintexts.put("nothing", "");
        plaintexts.put("BaseID", "<a:BaseID xmlns:a='" + ASSERTION + "'/>");
        plaintexts.put("Issuer", PLAIN.replace("NameID", "Issuer"));
        plaintexts.put("Assertion", "<a:Assertion xmlns:a='" + ASSERTION + "' ID='_inner'>" + NAME + "</a:Assertion>");
        plaintexts.put("another EncryptedID", encryptedId(PLAIN, decryption, false));
        plaintexts.put("NameID of another namespace", PLAIN.replace(ASSERTION, "urn:example:other"));
        plaintexts.put("two NameIDs", PLAIN + PLAIN);
        plaintexts.put("trailing text", PLAIN + "x");
        plaintexts.put("child element", PLAIN.replace("alice", "<a:NameID>alice</a:NameID>"));
        plaintexts.put("encrypted child", PLAIN.replace("alice", encryptedId(PLAIN, decryption, false)));
        plaintexts.put("DTD", "<!DOCTYPE a [<!ELEMENT a ANY>]>" + PLAIN);
        plaintexts.put("internal entity", "<!DOCTYPE a [<!ENTITY who 'alice'>]>" + PLAIN.replace("alice", "&who;"));
        plaintexts.put("undeclared entity", PLAIN.replace("alice", "&who;"));
        plaintexts.put("processing instruction", PLAIN.replace("alice", "<?x y?>alice"));
        plaintexts.put("empty value", PLAIN.replace("alice", ""));
        plaintexts.put("oversized value", PLAIN.replace("alice", "x".repeat(4097)));
        plaintexts.put("oversized qualifier", PLAIN.replace("SPProvidedID='original'",
                "SPProvidedID='" + "x".repeat(2049) + "'"));
        plaintexts.put("nilled", PLAIN.replaceFirst("<a:NameID ", "<a:NameID xmlns:xsi='" + XSI + "' xsi:nil='true' "));
        plaintexts.put("retyped", PLAIN.replaceFirst("<a:NameID ",
                "<a:NameID xmlns:xsi='" + XSI + "' xsi:type='a:EncryptedElementType' "));
        plaintexts.put("identifier of the request", PLAIN.replaceFirst("<a:NameID ", "<a:NameID ID='_failure' "));
        for (Map.Entry<String, String> plaintext : plaintexts.entrySet()) {
            assertNotEquals(PLAIN, plaintext.getValue(), plaintext.getKey());
            subjects.put("decrypts to " + plaintext.getKey(), encryptedId(plaintext.getValue(), decryption, false));
        }
        List<DynamicTest> tests = new ArrayList<>();
        for (boolean usePost : List.of(true, false))
            for (Map.Entry<String, String> subject : subjects.entrySet())
                tests.add(DynamicTest.dynamicTest(subject.getKey() + (usePost ? ", POST" : ", Redirect"), () -> {
                    KeyPair key = SamlPostLogoutTests.rsa();
                    AtomicInteger admissions = new AtomicInteger();
                    List<String> events = new ArrayList<>();
                    SamlServiceProvider sp = builder(key, counting(admissions), List.of(decryptionCredential()))
                            .observer(recording(events)).build();
                    // CBC is enabled so that its padding check runs and still reports nothing of its own.
                    assertRejected(acceptLogout(sp, identityProvider(key,
                            Set.of(SamlCompatibilityMode.AES_CBC_ENCRYPTION)), withSubject("_failure", subject.getValue()),
                            key, usePost), subject.getKey());
                    assertEquals(1, admissions.get());
                    assertEquals(REJECTED_EVENTS, events);
                }));
        return tests;
    }

    @Test void decryptedNameIdKeepsThePlainNameIdBoundaries() throws Exception {
        KeyPair key = SamlPostLogoutTests.rsa();
        SamlCredential decryption = decryptionCredential();
        SamlServiceProvider sp = provider(key, InMemorySamlReplayCache.fromLimit(SamlPostLogoutTests.CLOCK, 256),
                List.of(decryption));
        SamlIdentityProvider idp = identityProvider(key, Set.of());
        List<String> names = List.of(
                NAME.replace("alice", "x".repeat(4096)),
                NAME.replace("SPProvidedID='original'", "SPProvidedID='" + "x".repeat(2048) + "'"),
                NAME.replace("SPProvidedID='original'", "SPProvidedID=''"),
                NAME.replace("alice", "ali<!-- split -->ce"),
                NAME.replace("alice", " alice "),
                "<a:NameID>alice</a:NameID>");
        for (int index = 0; index < names.size(); index++) {
            String name = names.get(index);
            SamlLogoutRequest plain = accepted(acceptLogout(sp, idp, withSubject("_plain-" + index, name), key, true));
            for (boolean usePost : List.of(true, false))
                assertEquals(fields(plain), fields(accepted(acceptLogout(sp, idp,
                        withSubject("_encrypted-" + index + usePost, encryptedId(standalone(name), decryption, false)),
                        key, usePost))), name);
        }
    }

    @Test void aMissingRolloverKeySpendsOnlyTheRequestThatFailed() throws Exception {
        KeyPair key = SamlPostLogoutTests.rsa();
        SamlCredential oldKey = decryptionCredential();
        SamlCredential newKey = SamlDecryptionBudgetTests.credential("sp-signing-rsa-2048");
        SamlReplayCache shared = InMemorySamlReplayCache.fromLimit(SamlPostLogoutTests.CLOCK, 256);
        SamlServiceProvider before = provider(key, shared, List.of(oldKey));
        SamlServiceProvider after = provider(key, shared, List.of(newKey, oldKey));
        SamlIdentityProvider idp = identityProvider(key, Set.of());
        for (boolean usePost : List.of(true, false)) {
            String first = withSubject("_rollover-" + usePost, encryptedId(PLAIN, newKey, false));
            assertRejected(acceptLogout(before, idp, first, key, usePost), "key not configured yet");
            assertRejected(acceptLogout(after, idp, first, key, usePost), "the same message again");
            SamlLogoutRequest retried = accepted(acceptLogout(after, idp,
                    withSubject("_rollover-retry-" + usePost, encryptedId(PLAIN, newKey, false)), key, usePost));
            assertEquals("alice", retried.getNameId().getValue());
        }
    }

    @Test void aReplayIsRefusedAcrossBindings() throws Exception {
        KeyPair key = SamlPostLogoutTests.rsa();
        SamlCredential decryption = decryptionCredential();
        SamlServiceProvider sp = provider(key, InMemorySamlReplayCache.fromLimit(SamlPostLogoutTests.CLOCK, 256),
                List.of(decryption));
        SamlIdentityProvider idp = identityProvider(key, Set.of());
        for (boolean postFirst : List.of(true, false)) {
            String xml = withSubject("_replayed-" + postFirst, encryptedId(PLAIN, decryption, false));
            accepted(acceptLogout(sp, idp, xml, key, postFirst));
            assertRejected(acceptLogout(sp, idp, xml, key, postFirst), "same binding");
            assertRejected(acceptLogout(sp, idp, xml, key, !postFirst), "other binding");
            assertRejected(acceptLogout(sp, idp, request("_replayed-" + postFirst), key, postFirst),
                    "the same ID with a plain NameID");
        }
    }

    @Test void replayStoreOutcomesDoNotDependOnWhetherTheNameIdDecrypts() throws Exception {
        KeyPair key = SamlPostLogoutTests.rsa();
        SamlCredential decryption = decryptionCredential();
        SamlIdentityProvider idp = identityProvider(key, Set.of());
        for (boolean usePost : List.of(true, false)) for (boolean decrypts : List.of(true, false)) {
            String xml = withSubject("_store", decrypts ? encryptedId(PLAIN, decryption, false)
                    : SamlDecryptionBudgetTests.damage(encryptedId(PLAIN, decryption, false), false));
            for (SamlReplayCache.MarkResult outcome : SamlReplayCache.MarkResult.values()) {
                SamlLogoutRequestResult result = acceptLogout(provider(key,
                        (replayKey, expiry, remaining) -> outcome, List.of(decryption)), idp, xml, key, usePost);
                switch (outcome) {
                    case MARKED -> {
                        if (decrypts) accepted(result);
                        else assertRejected(result, "undecryptable");
                    }
                    case ALREADY_PRESENT -> assertRejected(result, "replayed");
                    case CAPACITY_REFUSED, UNAVAILABLE -> assertSame(SamlLogoutRequestResult.Unavailable.INSTANCE, result);
                    case INDETERMINATE -> assertSame(SamlLogoutRequestResult.Indeterminate.INSTANCE, result);
                }
            }
            for (SamlReplayCache replay : List.of(SamlPostLogoutTests.returningNullReplayCache(),
                    (SamlReplayCache) (replayKey, expiry, remaining) -> { throw new IllegalStateException("uncertain"); }))
                assertSame(SamlLogoutRequestResult.Indeterminate.INSTANCE,
                        acceptLogout(provider(key, replay, List.of(decryption)), idp, xml, key, usePost));
        }
    }

    private static SamlServiceProvider.@NonNull Builder builder(@NonNull KeyPair key, @NonNull SamlReplayCache replay,
            @NonNull List<@NonNull SamlCredential> decryption) {
        return SamlServiceProvider.withEntityId(SamlPostLogoutTests.SP)
                .assertionConsumerServiceUrl(URI.create("https://sp.example.test/acs"))
                .singleLogoutServiceUrl(SamlPostLogoutTests.SP_LOGOUT)
                .postSingleLogoutServiceUrl(SamlPostLogoutTests.SP_LOGOUT)
                .signingPrivateKey(key.getPrivate()).decryptionCredentials(decryption)
                .replayCache(replay).clock(SamlPostLogoutTests.CLOCK);
    }

    private static @NonNull SamlServiceProvider provider(@NonNull KeyPair key, @NonNull SamlReplayCache replay,
            @NonNull List<@NonNull SamlCredential> decryption) {
        return builder(key, replay, decryption).build();
    }

    private static @NonNull SamlIdentityProvider identityProvider(@NonNull KeyPair key,
            @NonNull Set<@NonNull SamlCompatibilityMode> compatibility) {
        return SamlIdentityProvider.withEntityId(SamlPostLogoutTests.IDP).connectionId("tenant-one")
                .redirectSingleSignOnService(URI.create("https://idp.example.test/sso"))
                .redirectSingleLogoutService(SamlPostLogoutTests.IDP_LOGOUT)
                .postSingleLogoutService(SamlPostLogoutTests.IDP_LOGOUT)
                .signingKeys(List.of(key.getPublic())).compatibility(compatibility).build();
    }

    private static @NonNull SamlObserver recording(@NonNull List<@NonNull String> events) {
        return new SamlObserver() {
            @Override public void willHandleOperation(@NonNull Operation operation) { events.add("will:" + operation); }
            @Override public void didHandleOperation(@NonNull Operation operation, @NonNull Outcome outcome,
                    @NonNull Duration elapsed) { events.add("did:" + operation + ":" + outcome); }
        };
    }

    private static @NonNull SamlCredential decryptionCredential() throws Exception {
        return SamlDecryptionBudgetTests.credential("sp-encryption-rsa-2048");
    }

    private static @NonNull String encryptedId(@NonNull String plaintext, @NonNull SamlCredential recipient,
            boolean cbc) throws Exception {
        return SamlDecryptionBudgetTests.encrypt(bytes(plaintext), recipient, 1, cbc)
                .replace("EncryptedAssertion", "EncryptedID");
    }

    /** The decrypted bytes are parsed on their own, so they carry their namespace declaration. */
    private static @NonNull String standalone(@NonNull String nameId) {
        return nameId.replaceFirst("<a:NameID", "<a:NameID xmlns:a='" + ASSERTION + "'");
    }

    private static @NonNull String withSubject(@NonNull String id, @NonNull String subject) {
        return request(id).replace(NAME, subject);
    }

    private static byte @NonNull [] bytes(@NonNull String value) { return value.getBytes(StandardCharsets.UTF_8); }

    private static @NonNull SamlLogoutRequest accepted(@NonNull SamlLogoutRequestResult result) {
        return assertInstanceOf(SamlLogoutRequestResult.Accepted.class, result).getRequest();
    }

    private static void assertRejected(@NonNull SamlLogoutRequestResult result, @NonNull String description) {
        assertSame(SamlLogoutRequestResult.Rejected.INSTANCE, result, description);
    }

    private static @NonNull List<@NonNull Object> fields(@NonNull SamlLogoutRequest request) {
        SamlNameId name = request.getNameId();
        return Arrays.asList(request.getIdentityProviderConnectionId(), name.getValue(), name.getFormat(),
                name.getNameQualifier(), name.getSpNameQualifier(), name.getSpProvidedId(), request.getSessionIndexes());
    }
}
