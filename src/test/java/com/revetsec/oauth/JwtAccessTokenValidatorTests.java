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

package com.revetsec.oauth;

import org.jspecify.annotations.NonNull;

import org.junit.jupiter.api.*;
import static org.junit.jupiter.api.Assertions.*;
import com.revetsec.testing.*;
import com.revetsec.jose.*;
import com.revetsec.json.*;
import com.revetsec.internal.http.*;
import com.revetsec.internal.jose.*;
import com.revetsec.OutboundUriPolicy;
import org.jspecify.annotations.Nullable;
import java.net.*;
import java.net.http.*;
import java.time.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.*;
import java.util.stream.*;
import static com.revetsec.oauth.Phase2Fixtures.*;
import static java.util.Objects.requireNonNull;

/** RFC9068 sections2.1,2.2,4; RFC7519 sections4.1.3--6; explicit untyped substitution boundary. */
final class JwtAccessTokenValidatorTests {
    @TestFactory @NonNull Stream<@NonNull DynamicTest> strictTypesAndCaseFolding() {
        return Stream.of("at+jwt","application/at+jwt","AT+JWT","APPLICATION/AT+JWT").map(t->DynamicTest.dynamicTest(t,()-> {
            VerifiedAccessToken result=assertInstanceOf(AccessTokenValidationResult.Succeeded.class, jwt().build().validateResult(bearer(token(claims(ISSUER),t)))).getAccessToken();
            assertEquals(ISSUER,result.getIssuer());assertEquals(Set.of("read","write"),result.getScopes());assertEquals(List.of(AUD),result.getAudiences());
            assertEquals(Optional.of("TEST-ONLY-client"),result.getClientId());assertEquals(Optional.of("TEST-ONLY-subject"),result.getSubject());assertTrue(result.getExpiresAt().isPresent());
            redacted(result,"TEST-ONLY-client","TEST-ONLY-subject","read","jti");
        }));
    }
    @TestFactory @NonNull Stream<@NonNull DynamicTest> strictAndCompatibilityNeverAcceptOtherExplicitProfiles() {
        return Stream.of("JWT","application/jwt","logout+jwt","secevent+jwt","dpop+jwt","id_token+jwt","").map(t->DynamicTest.dynamicTest("type="+t,()-> {
            Map<String,String> c=claims(ISSUER);c.put("app","true");
            assertInstanceOf(AccessTokenValidationResult.Rejected.class,jwt().build().validateResult(bearer(token(c,t))));
            if(!Set.of("JWT","application/jwt").contains(t)) assertInstanceOf(AccessTokenValidationResult.Rejected.class,
                    jwt().compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaims(Set.of("app")).build().validateResult(bearer(token(c,t))));
        }));
    }
    @Test void untypedRequiresAdditionalClaimAndOnlyRelaxesClientAndJwtId() {
        Map<String,String> c=claims(ISSUER);c.remove("client_id");c.remove("jti");c.put("app","true");
        JwtAccessTokenValidator validator=jwt().compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaims(Set.of("app")).build();
        assertTrue(assertInstanceOf(AccessTokenValidationResult.Succeeded.class, validator.validateResult(bearer(token(c,null)))).getAccessToken().getClientId().isEmpty());assertTrue(assertInstanceOf(AccessTokenValidationResult.Succeeded.class, validator.validateResult(bearer(token(c,"JWT")))).getAccessToken().getClientId().isEmpty());
        c.remove("iat");assertInstanceOf(AccessTokenValidationResult.Rejected.class,validator.validateResult(bearer(token(c,null))));
        c.put("iat",Long.toString(NOW.getEpochSecond()));c.remove("exp");assertInstanceOf(AccessTokenValidationResult.Rejected.class,validator.validateResult(bearer(token(c,"JWT"))));
        assertInstanceOf(AccessTokenValidationResult.Rejected.class,jwt().build().validateResult(bearer(token(claims(ISSUER),null))));
    }
    @TestFactory @NonNull Stream<@NonNull DynamicTest> identityClaimsRejectEvenWhenNull() {
        return Stream.of("nonce","at_hash","c_hash").flatMap(n->Stream.of("null","\"TEST-ONLY-identity\"").map(v->DynamicTest.dynamicTest(n+v,()-> {
            Map<String,String> c=claims(ISSUER);c.put("app","true");c.put(n,v);
            AccessTokenValidationResult.Rejected rejected=assertInstanceOf(AccessTokenValidationResult.Rejected.class,jwt().compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaims(Set.of("app")).build().validateResult(bearer(token(c,"JWT"))));
            assertEquals(AccessTokenValidationException.Reason.UNTYPED_IDENTITY_CLAIM_PRESENT,rejected.getReason());redacted(rejected,"TEST-ONLY-identity","TEST-ONLY-subject");
        })));
    }
    // A user's access token commonly carries auth_time (RFC 9068 section 2.2.1). These are the claim shapes of an Okta
    // custom authorization server, Keycloak, Cognito with a resource binding, and a user's token for an API at Microsoft
    // Entra ID, each with its documented setting.
    @TestFactory @NonNull Stream<@NonNull DynamicTest> untypedUserAccessTokensWithAuthenticationTimeAreAccepted() {
        Map<String,Map<String,String>> tokens=Map.of(
                "okta",Map.of("ver","1","cid","\"0oaclient\"","uid","\"00uuser\"","scp","[\"read\",\"write\"]"),
                "keycloak",Map.of("typ","\"Bearer\"","azp","\"web\"","sid","\"session\"","acr","\"1\""),
                "cognito",Map.of("token_use","\"access\"","client_id","\"web\"","version","2"),
                "entra",Map.of("azp","\"web\"","azpacr","\"1\"","oid","\"user\"","tid","\"tenant\"","uti","\"id\"","ver","\"2.0\"","scp","\"read write\""));
        Map<String,UnaryOperator<JwtAccessTokenValidator.Builder>> settings=Map.of(
                "okta",b->b.scopeClaimName("scp").requiredClaims(Set.of("cid")),
                "keycloak",b->b.requiredClaimValues(Map.of("typ","Bearer")),
                "cognito",b->b.requiredClaimValues(Map.of("token_use","access")),
                "entra",b->b.scopeClaimName("scp").requiredClaims(Set.of("scp")));
        return Stream.of("okta","keycloak","cognito","entra").map(provider->DynamicTest.dynamicTest(provider,()-> {
            Map<String,String> c=claims(ISSUER);c.remove("client_id");c.remove("jti");if(Set.of("okta","entra").contains(provider))c.remove("scope");
            c.put("auth_time",Long.toString(NOW.getEpochSecond()));c.putAll(requireNonNull(tokens.get(provider)));
            JwtAccessTokenValidator validator=requireNonNull(settings.get(provider)).apply(jwt().compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS)).build();
            for(String type:new String[]{null,"JWT"})
                assertEquals(Set.of("read","write"),assertInstanceOf(AccessTokenValidationResult.Succeeded.class,validator.validateResult(bearer(token(c,type)))).getAccessToken().getScopes());
            c.remove("aud");
            assertEquals(Optional.of(JoseException.Reason.MISSING_CLAIM),assertInstanceOf(AccessTokenValidationResult.Rejected.class,validator.validateResult(bearer(token(c,"JWT")))).getJoseReason());
        }));
    }
    // The ID token is for an API that is its own client, from a flow that sent no nonce and returns no at_hash, so only
    // the required claim or value tells it from an access token.
    @Test void anIdTokenWithoutMarkerClaimsNeverPassesAsAnUntypedAccessToken() {
        Map<String,String> c=claims(ISSUER);for(String name:List.of("client_id","scope"))c.remove(name);
        c.put("auth_time",Long.toString(NOW.getEpochSecond()));c.put("azp",JsonText.string(AUD));c.put("sid","\"session\"");c.put("typ","\"ID\"");c.put("token_use","\"id\"");
        for(String name:List.of("oid","tid","uti","ver"))c.put(name,"\"entra\"");c.put("roles","[\"reader\"]");
        for(Map<String,String> values:List.of(Map.of("typ","Bearer"),Map.of("token_use","access")))
            assertEquals(AccessTokenValidationException.Reason.REQUIRED_CLAIM_MISMATCH,assertInstanceOf(AccessTokenValidationResult.Rejected.class,
                    jwt().compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaimValues(values).build().validateResult(bearer(token(c,"JWT")))).getReason());
        for(String name:List.of("cid","scp"))
            assertInstanceOf(AccessTokenValidationResult.Rejected.class,jwt().compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaims(Set.of(name)).build().validateResult(bearer(token(c,"JWT"))));
    }
    @TestFactory @NonNull Stream<@NonNull DynamicTest> untypedModeNeedsAClaimThatIdTokensDoNotCarry() {
        List<String> identityTokenClaims=List.of("iss","sub","aud","exp","iat","nbf","jti","auth_time","nonce","acr","amr","azp","sid","at_hash","c_hash","s_hash","client_id",
                "name","given_name","family_name","middle_name","nickname","preferred_username","profile","picture","website","email","email_verified","gender","birthdate",
                "zoneinfo","locale","phone_number","phone_number_verified","address","updated_at");
        return Stream.concat(Stream.of(DynamicTest.dynamicTest("nothing required",()->assertIndistinguishable(Set.of(),Map.of())),
                DynamicTest.dynamicTest("every ID token claim",()->assertIndistinguishable(Set.copyOf(identityTokenClaims),Map.of("azp","client")))),
                identityTokenClaims.stream().map(name->DynamicTest.dynamicTest(name,()-> {
                    assertIndistinguishable(Set.of(name),Map.of());assertIndistinguishable(Set.of(),Map.of(name,"value"));
                    assertNotNull(jwt().requiredClaims(Set.of(name)).requiredClaimValues(Map.of(name,"value")).build());
                    assertNotNull(jwt().compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaims(Set.of(name,"scope")).build());
                    assertNotNull(jwt().compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaims(Set.of(name)).requiredClaimValues(Map.of("typ","Bearer")).build());
                })));
    }
    private static void assertIndistinguishable(@NonNull Set<@NonNull String> claims,@NonNull Map<@NonNull String,@NonNull String> values) {
        String message=requireNonNull(assertThrows(IllegalArgumentException.class,()->jwt().compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaims(claims).requiredClaimValues(values).build()).getMessage());
        assertTrue(message.contains("requiredClaimValues")&&message.contains("requiredClaims "),message);
    }
    @TestFactory @NonNull Stream<@NonNull DynamicTest> requiredClaimValuesMatchExactlyInEveryMode() {
        Map<String,JwtAccessTokenValidator> validators=Map.of("strict",jwt().requiredClaimValues(Map.of("app","TEST-ONLY-value","other","second")).build(),
                "untyped",jwt().compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaimValues(Map.of("app","TEST-ONLY-value","other","second")).build());
        return Stream.of("strict at+jwt","untyped at+jwt","untyped JWT").map(mode->DynamicTest.dynamicTest(mode,()-> {
            JwtAccessTokenValidator validator=requireNonNull(validators.get(mode.substring(0,mode.indexOf(' '))));String type=mode.substring(mode.indexOf(' ')+1);
            Map<String,String> c=claims(ISSUER);c.put("app","\"TEST-ONLY-value\"");c.put("other","\"second\"");
            assertInstanceOf(AccessTokenValidationResult.Succeeded.class,validator.validateResult(bearer(token(c,type))));
            for(String value:new String[]{null,"null","\"\"","\"test-only-value\"","\"TEST-ONLY-value \"","\"TEST-ONLY-value-2\"","1","true","[\"TEST-ONLY-value\"]","{\"app\":\"TEST-ONLY-value\"}"}) {
                if(value==null)c.remove("app");else c.put("app",value);
                AccessTokenValidationResult.Rejected rejected=assertInstanceOf(AccessTokenValidationResult.Rejected.class,validator.validateResult(bearer(token(c,type))),value);
                assertEquals(AccessTokenValidationException.Reason.REQUIRED_CLAIM_MISMATCH,rejected.getReason(),value);assertEquals(BearerError.INVALID_TOKEN,rejected.getBearerError());
                redacted(rejected,"TEST-ONLY-value","app");assertFalse(requireNonNull(AccessTokenValidationException.fromReason(rejected.getReason()).getMessage()).contains("TEST-ONLY"));
            }
            c.put("app","\"TEST-ONLY-value\"");c.remove("other");
            assertEquals(AccessTokenValidationException.Reason.REQUIRED_CLAIM_MISMATCH,assertInstanceOf(AccessTokenValidationResult.Rejected.class,validator.validateResult(bearer(token(c,type)))).getReason());
        }));
    }
    @TestFactory @NonNull Stream<@NonNull DynamicTest> requiredClaimsAreTypedPresentAndNonempty() {
        return Stream.of("iss","aud","sub","client_id","jti","exp","iat").flatMap(n->Stream.of("absent","null","42","\"\"").filter(v->!(v.equals("42")&&Set.of("exp","iat").contains(n))).map(v->DynamicTest.dynamicTest(n+v,()-> {
            Map<String,String> c=claims(ISSUER);if(v.equals("absent"))c.remove(n);else c.put(n,v);
            assertInstanceOf(AccessTokenValidationResult.Rejected.class,jwt().build().validateResult(bearer(token(c,"at+jwt"))));
        })));
    }
    @TestFactory @NonNull Stream<@NonNull DynamicTest> audienceIssuerConfirmationAndRequiredClaimFailuresReleaseNoProof() {
        return Stream.of(Map.entry("aud","\"other\""),Map.entry("iss","\"https://other.example\""),Map.entry("cnf","null"),Map.entry("cnf","{}"),Map.entry("app","null")).map(e->DynamicTest.dynamicTest(e.toString(),()-> {
            Map<String,String> c=claims(ISSUER);c.put(e.getKey(),e.getValue());
            assertInstanceOf(AccessTokenValidationResult.Rejected.class,jwt().requiredClaims(e.getKey().equals("app")?Set.of("app"):Set.of()).build().validateResult(bearer(token(c,"at+jwt"))));
        }));
    }
    @Test void exactExpiryAndSkewEdgesAndFractionalNumericDate() {
        Map<String,String> c=claims(ISSUER);c.put("exp",Long.toString(NOW.getEpochSecond()));
        AccessTokenValidationResult.Rejected r=assertInstanceOf(AccessTokenValidationResult.Rejected.class,jwt().build().validateResult(bearer(token(c,"at+jwt"))));assertEquals(Optional.of(JoseException.Reason.EXPIRED),r.getJoseReason());
        JwtAccessTokenValidator skew=jwt().clockSkew(Duration.ofSeconds(1)).build();assertNotNull(assertInstanceOf(AccessTokenValidationResult.Succeeded.class, skew.validateResult(bearer(token(c,"at+jwt")))).getAccessToken());
        c.put("exp",Long.toString(NOW.minusSeconds(1).getEpochSecond()));assertInstanceOf(AccessTokenValidationResult.Rejected.class,skew.validateResult(bearer(token(c,"at+jwt"))));
        c=claims(ISSUER);c.put("iat",Long.toString(NOW.plusSeconds(1).getEpochSecond()));c.put("nbf",Long.toString(NOW.plusSeconds(1).getEpochSecond()));assertNotNull(assertInstanceOf(AccessTokenValidationResult.Succeeded.class, skew.validateResult(bearer(token(c,"at+jwt")))).getAccessToken());
        c.put("iat",Long.toString(NOW.plusSeconds(2).getEpochSecond()));assertInstanceOf(AccessTokenValidationResult.Rejected.class,skew.validateResult(bearer(token(c,"at+jwt"))));
        c=claims(ISSUER);c.put("nbf",Long.toString(NOW.plusSeconds(2).getEpochSecond()));assertInstanceOf(AccessTokenValidationResult.Rejected.class,skew.validateResult(bearer(token(c,"at+jwt"))));
        c=claims(ISSUER);c.put("exp",NOW.plusSeconds(1).getEpochSecond()+".5");assertNotNull(assertInstanceOf(AccessTokenValidationResult.Succeeded.class, jwt().build().validateResult(bearer(token(c,"at+jwt")))).getAccessToken());
    }
    @TestFactory @NonNull Stream<@NonNull DynamicTest> scopeFormsAreExplicitAndInvalidFormsReject() {
        return Stream.of("null","42","[\"read\",null]","\"read  write\"","\"read\\twrite\"",JsonText.string("read "+(char)34+"bad"),
                "{}","true","[[\"read\"]]","[{\"read\":true}]","[\"read\",1]","[\"\"]","[\"read write\"]","[\"read\",\" \"]","[\"read\\twrite\"]","[\"a\\\"b\"]","[\"a\\\\b\"]","[\"réad\"]").map(v->DynamicTest.dynamicTest(v,()-> {
            Map<String,String> c=claims(ISSUER);c.put("scope",v);assertInstanceOf(AccessTokenValidationResult.Rejected.class,jwt().build().validateResult(bearer(token(c,"at+jwt"))));
            c.remove("scope");c.put("scp",v);assertInstanceOf(AccessTokenValidationResult.Rejected.class,jwt().scopeClaimName("scp").build().validateResult(bearer(token(c,"at+jwt"))));
        }));
    }
    @Test void scopeAbsentEmptyAndScpArrayHaveNoImplicitPermission() {
        Map<String,String> c=claims(ISSUER);c.remove("scope");assertEquals(Set.of(),assertInstanceOf(AccessTokenValidationResult.Succeeded.class, jwt().build().validateResult(bearer(token(c,"at+jwt")))).getAccessToken().getScopes());
        c.put("scope","\"\"");assertEquals(Set.of(),assertInstanceOf(AccessTokenValidationResult.Succeeded.class, jwt().build().validateResult(bearer(token(c,"at+jwt")))).getAccessToken().getScopes());
        c.put("scp","[\"read\",\"write\"]");assertEquals(Set.of("read","write"),assertInstanceOf(AccessTokenValidationResult.Succeeded.class, jwt().scopeClaimName("scp").build().validateResult(bearer(token(c,"at+jwt")))).getAccessToken().getScopes());
        c.put("scp","\"read write\"");assertEquals(Set.of("read","write"),assertInstanceOf(AccessTokenValidationResult.Succeeded.class, jwt().scopeClaimName("scp").build().validateResult(bearer(token(c,"at+jwt")))).getAccessToken().getScopes());
    }
    @TestFactory @NonNull Stream<@NonNull DynamicTest> scopeMayBeAnArrayOfNamesInBothClaimsAndBothModes() {
        Map<String,Set<String>> forms=Map.of("[]",Set.of(),"[\"read\"]",Set.of("read"),"[\"read\",\"write\",\"read\"]",Set.of("read","write"),"[\"cloud_controller.read\"]",Set.of("cloud_controller.read"));
        return Stream.of("scope","scp").flatMap(name->forms.entrySet().stream().map(form->DynamicTest.dynamicTest(name+form.getKey(),()-> {
            Map<String,String> c=claims(ISSUER);c.remove("scope");c.put(name,form.getKey());c.put("app","true");
            for(AccessTokenValidationResult result:List.of(jwt().scopeClaimName(name).build().validateResult(bearer(token(c,"at+jwt"))),
                    jwt().scopeClaimName(name).compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaims(Set.of("app")).build().validateResult(bearer(token(c,"JWT")))))
                assertEquals(form.getValue(),assertInstanceOf(AccessTokenValidationResult.Succeeded.class,result).getAccessToken().getScopes());
        })));
    }
    @Test void malformedHeaderAndSignatureShapePrecedeEveryNetworkRequest() throws Exception {
        try(TestHttpsServer server=TestHttpsServer.start()) {
            JwtAccessTokenValidator validator=JwtAccessTokenValidator.withIssuer(server.getBaseUri().toString()).expectedAudiences(Set.of(AUD)).httpClient(TestTls.httpClient()).build();
            Map<String,String> c=claims(server.getBaseUri().toString());
            List<String> bad=new ArrayList<>(List.of("broken",token(c,"JWT"),TestJws.withAlgorithm(TestJws.Algorithm.RS256).typ("at+jwt").headerMember("jwk","{}").payload("{}").sign(TestJwk.Fixture.IDP_SIGNING_RSA_2048.getPrivateKey()),
                    TestJws.withAlgorithm(TestJws.Algorithm.RS256).typ("at+jwt").headerMember("crit","[]").payload("{}").sign(TestJwk.Fixture.IDP_SIGNING_RSA_2048.getPrivateKey()),
                    TestJws.builder().alg("none").typ("at+jwt").payload("{}").withSignature(new byte[0])));
            String valid=token(c,"at+jwt");bad.add(valid.substring(0,valid.lastIndexOf('.')+1)+"AQ");
            for(String token:bad) assertInstanceOf(AccessTokenValidationResult.Rejected.class,validator.validateResult(bearer(token)));
            assertEquals(0,server.getRequests().size());
            response(server,"/.well-known/oauth-authorization-server",503,"application/json","{}");
            assertThrows(OAuthErrorResponseException.class,()->validator.validateResult(bearer(valid)));assertEquals(1,server.getRequests().size());
        }
    }
    @Test void signatureFailureAndRemoteJwksOutageKeepTheirDistinctPaths() throws Exception {
        String forged=TestJws.withAlgorithm(TestJws.Algorithm.RS256).kid("key").typ("at+jwt").payload(JsonText.object(new ArrayList<>(claims(ISSUER).entrySet()))).sign(TestJwk.Fixture.NEGATIVE_ATTACKER_RSA_2048.getPrivateKey());
        assertEquals(Optional.of(JoseException.Reason.SIGNATURE_MISMATCH),assertInstanceOf(AccessTokenValidationResult.Rejected.class,jwt().build().validateResult(bearer(forged))).getJoseReason());
        try(TestHttpsServer server=TestHttpsServer.start()) {
            response(server,"/jwks",503,"application/json","{}");JwtAccessTokenValidator validator=jwt().jwksSource(RemoteJwksSource.withUri(server.uri("/jwks")).httpClient(TestTls.httpClient()).build()).build();
            assertThrows(JwksUnavailableException.class,()->validator.validateResult(bearer(token(claims(ISSUER),"at+jwt"))));assertEquals(1,server.getRequests().size());
        }
    }
    @TestFactory @NonNull Stream<@NonNull DynamicTest> explicitlyConfiguredPublicKeyAlgorithmsUseTheExistingEngine() {
        return Stream.of(TestJws.Algorithm.RS256,TestJws.Algorithm.PS256,TestJws.Algorithm.ES256,TestJws.Algorithm.ES384,TestJws.Algorithm.ES512,TestJws.Algorithm.EDDSA,TestJws.Algorithm.ED25519).map(a->DynamicTest.dynamicTest(a.name(),()->{
            TestJwk.Fixture f=switch(a) {case ES256->TestJwk.Fixture.IDP_SIGNING_EC_P256;case ES384->TestJwk.Fixture.IDP_SIGNING_EC_P384;case ES512->TestJwk.Fixture.IDP_SIGNING_EC_P521;case EDDSA,ED25519->TestJwk.Fixture.ED25519;default->TestJwk.Fixture.IDP_SIGNING_RSA_2048;};
            JwsAlgorithm algorithm=JwsAlgorithm.valueOf(a.name());StaticJwksSource source=StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(TestJwk.withFixture(f).kid("key").alg(a.getWireValue()).toKeySetJson())).getJwks());
            String compact=TestJws.withAlgorithm(a).kid("key").typ("at+jwt").payload(JsonText.object(new ArrayList<>(claims(ISSUER).entrySet()))).sign(f.getPrivateKey());
            assertNotNull(assertInstanceOf(AccessTokenValidationResult.Succeeded.class, jwt().jwksSource(source).allowedAlgorithms(Set.of(algorithm)).build().validateResult(bearer(compact))).getAccessToken());
            if(algorithm!=JwsAlgorithm.RS256)assertInstanceOf(AccessTokenValidationResult.Rejected.class,jwt().jwksSource(source).build().validateResult(bearer(compact)));
        }));
    }
    @Test void allHmacAlgorithmsAreInvalidConfigurationAndNeverCauseKeyRequests() {
        for(JwsAlgorithm a:Set.of(JwsAlgorithm.HS256,JwsAlgorithm.HS384,JwsAlgorithm.HS512))assertThrows(IllegalArgumentException.class,()->jwt().allowedAlgorithms(Set.of(a)).build());
    }
    @Test void preparedOperationRechecksLengthAndAlgorithmBeforeSelectingKeys() throws Exception {
        Map<String,String> c=claims(ISSUER);c.put("large",JsonText.string("x".repeat(9000)));PreparedJws p=JwtProcessor.prepare(token(c,"at+jwt"),JoseHeaderPolicy.fromSettings(65536,Set.of(JwsAlgorithm.RS256),Set.of("at+jwt"),true));
        JwtValidator v=JwtValidator.withIssuer(ISSUER).jwksSource(keys()).expectedAudiences(Set.of(AUD)).allowedTypes(Set.of("at+jwt")).maximumTokenLength(8192).clock(CLOCK).build();assertEquals(JoseException.Reason.TOKEN_TOO_LARGE,assertThrows(JoseException.class,()->JwtValidationAccess.get().validatePrepared(v,p,()->Duration.ofSeconds(1).toNanos())).getReason());
        JwtValidator wrong=JwtValidator.withIssuer(ISSUER).jwksSource(keys()).expectedAudiences(Set.of(AUD)).allowedTypes(Set.of("at+jwt")).allowedAlgorithms(Set.of(JwsAlgorithm.PS256)).clock(CLOCK).build();assertEquals(JoseException.Reason.ALGORITHM_NOT_ALLOWED,assertThrows(JoseException.class,()->JwtValidationAccess.get().validatePrepared(wrong,p,()->Duration.ofSeconds(1).toNanos())).getReason());
    }

    @Test void clockRegressionStillChecksCurrentIssuedAtAndExactZeroSkew() {
        RewindableClock clock=RewindableClock.fromInstant(NOW);JwtAccessTokenValidator validator=jwt().clock(clock).clockSkew(Duration.ZERO).build();BearerToken input=bearer(token(claims(ISSUER),"at+jwt"));assertNotNull(assertInstanceOf(AccessTokenValidationResult.Succeeded.class, validator.validateResult(input)).getAccessToken());clock.rewind(Duration.ofSeconds(1));assertEquals(Optional.of(JoseException.Reason.ISSUED_IN_FUTURE),assertInstanceOf(AccessTokenValidationResult.Rejected.class,validator.validateResult(input)).getJoseReason());clock.advance(Duration.ofSeconds(1));assertNotNull(assertInstanceOf(AccessTokenValidationResult.Succeeded.class, validator.validateResult(input)).getAccessToken());
    }

}
