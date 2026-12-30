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

package example.app;

import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oidc.OidcClient;
import com.revetsec.saml.*;
import com.revetsec.scim.*;
import com.revetsec.testkit.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

final class KitChecks {
    static void checkKits() {
        var clock = java.time.Clock.systemUTC();
        var acs = URI.create("https://app.example/acs");
        var partner = FakeSamlIdentityProvider.withEntityId("https://idp.example").connectionId("work")
                .redirectSingleSignOnService(URI.create("https://idp.example/sso"))
                .serviceProviderEntityId("https://app.example/sp").assertionConsumerServiceUrl(acs).clock(clock).build();
        var sp = SamlServiceProvider.withEntityId("https://app.example/sp").assertionConsumerServiceUrl(acs)
                .clock(clock).replayCache(InMemorySamlReplayCache.fromLimit(clock, 1000)).build();
        String key = Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII));
        var sealer = StateSealer.withActiveKey(SealingKey.fromBase64("test", key)).build();
        var login = (SamlAuthenticationRequestResult.Prepared) sp.beginAuthenticationResult(partner.getIdentityProvider());
        var post = partner.approve(login.getRedirectUri(), "member");
        var parsed = (SamlPostBindingParseResult.Parsed) SamlPostBindingMessage.fromFormBodyResult(
                post.toHttpBodyWithPersonalData(), List.of(post.getContentType()), null);
        String pending = login.getPendingAuthentication().toSealedForm(sealer, "browser");
        var callback = sp.completeAuthenticationResult(parsed.getMessage(),
                PendingSamlAuthenticationSource.fromSealedForm(pending, sealer, "browser"), partner.getIdentityProvider());
        check(callback instanceof SamlAuthenticationResult.Succeeded, "SAML callback");

        var user = ScimResourceType.userInstance();
        var scim = ScimServiceProvider.builder().baseUri(URI.create("https://api.example/scim/v2/"))
                .resourceTypes(List.of(user))
                .serviceProviderConfig(ScimServiceProviderConfig.builder().filterSupported(true).patchSupported(true).etagSupported(true).build())
			.filterPolicies(java.util.Map.of(user, ScimFilterPolicy.builder()
					.allowedComparisons(java.util.Map.of("userName", java.util.Set.of(ScimComparisonOperator.EQ))).build()))
			.stringMatching((path, definition, op, value, literal) -> op == ScimComparisonOperator.EQ
					&& value.matches("[ -~]+") && literal.matches("[ -~]+")
					? ScimStringMatchResult.fromMatched(value.equalsIgnoreCase(literal)) : ScimStringMatchResult.unsupportedInstance()).build();
        check(sp.completeAuthenticationResult(parsed.getMessage(), PendingSamlAuthenticationSource.fromSealedForm(
                pending, sealer, "browser"), partner.getIdentityProvider()) instanceof SamlAuthenticationResult.Rejected, "SAML reuse");
        var row = new java.util.concurrent.atomic.AtomicReference<ScimResource>();
        var select = ((ScimAttributeSelectionResult.Succeeded) scim.parseAttributeSelectionResult(user, "")).getAttributeSelection();
        var client = ScimTestClient.withBaseUri(scim.getBaseUri()).exchange(request -> {
            var types = request.getHeaders().get("Content-Type");
            var payload = request.toHttpBodyWithPersonalData();
            ScimResponseResult result;
            if (request.getMethod().equals("POST")) {
                var input = (ScimResourceParseResult.Succeeded) scim.parseResourceResult(user, types, payload);
                row.set(version(scim, input.getResource(), 1));
                result = scim.createdResponseResult(row.get(), input.getSuppliedAttributePaths(), select);
            } else if (request.getUri().getRawQuery() != null) {
                var query = ((ScimQueryParseResult.Succeeded) scim.parseQueryResult(user, request.getUri().getRawQuery())).getQuery();
                var evaluated = ScimFilterEvaluator.fromServiceProvider(scim).evaluateResult(row.get(), query.getFilter().orElseThrow());
                check(((ScimFilterEvaluationResult.Succeeded) evaluated).isMatched(), "SCIM filter");
                result = scim.listResponseResult(ScimListPage.withQuery(query).totalResults(1L).resources(List.of(row.get())).build());
            } else if (request.getMethod().equals("PATCH")) {
                if (!request.getHeaders().get("If-Match").equals(List.of(row.get().getVersion().orElseThrow())))
                    return ScimTestResponse.fromResponse(scim.errorResponse(ScimError.preconditionFailedInstance()));
                var patch = ((ScimPatchParseResult.Succeeded) scim.parsePatchRequestResult(user, types, payload)).getPatchRequest();
                var change = (ScimPatchApplicationResult.Succeeded) scim.applyPatchResult(row.get(), patch);
                row.set(version(scim, change.getPatchResult().getResource(), 2));
                result = scim.patchResponseResult(row.get(), patch.getSuppliedAttributePaths(), select);
            } else {
                check(request.getUri().equals(scim.resourceLocationFor(user, "u-1")), "SCIM ID");
                result = scim.resourceResponseResult(row.get(), select);
            }
            return ScimTestResponse.fromResponse(((ScimResponseResult.Prepared) result).getResponse());
        }).build();
        var created = client.postUser("member", "hr-12");
        check(created.getStatusCode() == 201, "SCIM reply");
        var version = created.getEntityTag().orElseThrow();
        check(client.getUser("u-1").getStatusCode() == 200, "SCIM GET");
        check(client.findUsersByUserName("member", 1, 10).getStatusCode() == 200, "SCIM search");
        var changed = client.setUserActive("u-1", false, version);
        check(changed.getStatusCode() == 200 && !version.equals(changed.getEntityTag().orElseThrow()), "SCIM update");
        check(client.setUserActive("u-1", true, version).getStatusCode() == 412, "stale version");
        check(!ScimUser.fromResource(row.get()).isActive().orElseThrow(), "SCIM status");
        var provider = FakeOidcProvider.withIssuer("https://login.example").requireDpop(true).requireDpopNonce(true).build();
        var oidc = OidcClient.withIssuer(provider.getIssuer()).clientId("web-app").requireDpop(true).dpopKeySealer(sealer)
                .clientAuthentication(ClientAuthentication.fromClientSecretBasic("test"))
                .redirectUri(URI.create("https://app.example/callback")).httpClient(provider.getHttpClient()).build();
        var authentication = provider.signIn(oidc, JwtClaimsSet.builder().subject("alice").build());
        check(authentication.getTokens().getAccessToken().getDpopKey().isPresent(), "bound login");
    }

    private static ScimResource version(ScimServiceProvider scim, ScimResource user, int version) {
        var meta = com.revetsec.json.JsonObject.builder().put("resourceType", "User").put("version", "W/\"" + version + "\"")
                .put("location", scim.resourceLocationFor(user.getResourceType(), "u-1").toString()).build();
        var fields = new java.util.LinkedHashMap<>(user.getDocument().getMembers());
        fields.put("id", com.revetsec.json.JsonString.fromValue("u-1"));
        fields.put("meta", meta);
        return user.copy().document(com.revetsec.json.JsonObject.fromMembers(fields)).finish();
    }

    private static void check(boolean pass, String operation) {
        if (!pass) throw new AssertionError(operation);
    }
}
