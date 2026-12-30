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
package example.issuer;

import com.revetsec.oauth.*;
import com.revetsec.oauth.server.*;
import com.revetsec.soklet.SokletBearer;
import com.soklet.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/** Every MCP operation validates online, then performs independent scope/tool/tenant/object authorization. */
final class IssuerAdmission implements McpAdmissionController {
    private final IssuerResources app;
    private final byte @NonNull [] partitionKey;
    IssuerAdmission(@NonNull IssuerResources app) {
        this.app=java.util.Objects.requireNonNull(app);
        this.partitionKey=app.admissionPartitionKey.clone();
    }
    @Override public @NonNull McpAdmissionDecision admit(@NonNull McpAdmissionContext context) {
        Request request=context.getRequest();
        URI resource=app.config.resourceForEndpoint(context.getEndpoint().getPath()).orElse(null);
        if(resource==null) return fixed(403,"Operation not permitted");
        if(!LocalInputs.headers(request,"Host").equals(List.of(resource.getRawAuthority()))) return fixed(403,"Operation not permitted");
        // MCP clients need the named missing-metadata compatibility path; browser metadata is still checked.
        if(!app.browserOriginCompatible(request)) return fixed(403,"Operation not permitted");
        String scope=switch(context.getOperationType()) {
            case INITIALIZE,NOTIFICATIONS_INITIALIZED,PING,SERVER_DISCOVER,TOOLS_LIST,PROMPTS_LIST,RESOURCES_LIST,RESOURCES_TEMPLATES_LIST,SKILLS_LIST -> "mcp:discover";
            case TOOLS_CALL -> context.getOperationName().filter("whoami"::equals).isPresent()?"mcp:whoami":null;
            default -> null;
        };
        if(scope==null) return fixed(403,"Operation not permitted");
        try {
            var authorization=LocalInputs.headers(request,"Authorization");
            var proofs=LocalInputs.headers(request,"DPoP");
            var route=CredentialRoute.select(authorization,proofs,app.config.dpop);
            OAuthIssuerCallerResult result;
            switch(route) {
                case ABSENT -> {return challenge(401,null,scope,resource);}
                case MALFORMED -> {
                    if(app.config.dpop && CredentialRoute.proofPresentation(authorization,proofs))
                        return proofChallenge(DpopError.INVALID_REQUEST,scope,resource);
                    return challenge(400,BearerError.INVALID_REQUEST,scope,resource);
                }
                case DPOP -> result=app.server.validateDpopCallerResult(resource.toString(),request.getHttpMethod().name(),
                        request.getRawPath(),authorization,proofs);
                case BEARER -> {
                    if(!(SokletBearer.bearerTokenResultFor(request) instanceof BearerTokenResult.Present present))
                        return challenge(400,BearerError.INVALID_REQUEST,scope,resource);
                    result=app.server.validateCallerResult(present.getToken(),resource.toString());
                }
                default -> {return fixed(403,"Operation not permitted");}
            }
            String kind,identifier;
            Set<String> scopes;
            if(result instanceof OAuthIssuerCallerResult.User user) {
                var proof=user.getAccessToken();
                if(!proof.getIssuer().equals(app.config.origin.toString()) || !proof.getAudiences().contains(resource.toString()))
                    return route==CredentialRoute.DPOP ? proofChallenge(DpopError.INVALID_TOKEN,scope,resource)
                            : challenge(401,BearerError.INVALID_TOKEN,scope,resource);
                kind="user";
                identifier=proof.getSubject().orElseThrow();
                scopes=proof.getScopes();
            } else if(result instanceof OAuthIssuerCallerResult.Client client && client.getResource().equals(resource.toString())) {
                kind="client";
                identifier=client.getClientId();
                scopes=client.getScopes();
            } else if(result instanceof OAuthIssuerCallerResult.DpopRejected refused) {
                return proofChallenge(refused.getDpopError(),scope,resource);
            } else if(result instanceof OAuthIssuerCallerResult.BearerRejected refused) {
                return challenge(refused.getBearerError().getStatusCode(),refused.getBearerError(),scope,resource);
            } else return fixed(403,"Operation not permitted");
            if(!scopes.contains(scope)) return route==CredentialRoute.DPOP
                    ? proofChallenge(DpopError.INSUFFICIENT_SCOPE,scope,resource)
                    : challenge(403,BearerError.INSUFFICIENT_SCOPE,scope,resource);
            String partition=partition(resource,kind,identifier);
            return McpAdmissionDecision.accepted(McpAdmissionIdentity.withRateLimitPartitionKey(partition).authorizationPartitionKey(partition)
                    .principal(new Principal(kind,scopes,partition)).build());
        } catch(OAuthServerException unavailable) {return fixed(503,"Validation service unavailable");}
    }
    @NonNull String partition(@NonNull URI resource,@NonNull String kind,@NonNull String identifier) {
        try {
            Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(partitionKey,"HmacSHA256"));
            for(String part:List.of(app.config.origin.toString(),resource.toString(),kind,identifier)) {
                byte[] value=part.getBytes(StandardCharsets.UTF_8);
                mac.update(java.nio.ByteBuffer.allocate(4).putInt(value.length).array());
                mac.update(value);
            }
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal());
        } catch(java.security.GeneralSecurityException unavailable) {throw new IllegalStateException("Partition service unavailable.");}
    }
    private @NonNull McpAdmissionDecision challenge(int status,@Nullable BearerError error,@NonNull String scope,@NonNull URI resource) {
        BearerChallenge.Builder b=BearerChallenge.builder().resourceMetadata(app.config.origin.resolve("/.well-known/oauth-protected-resource"+resource.getRawPath())).scopes(error==null?IssuerConfig.SCOPES.stream().sorted().toList():List.of(scope)).allowInsecureLoopback(app.config.loopback);
        if(error!=null) b.error(error);
        var fields=new java.util.ArrayList<String>();
        fields.add(b.build().getHeaderValue());
        if(app.config.dpop && error==null) fields.add(proofHeader(null,scope,resource));
        return refused(status,fields);
    }
    private @NonNull String proofHeader(@Nullable DpopError error,@NonNull String scope,@NonNull URI resource) {
        return DpopChallenge.withAlgorithms(Set.of(com.revetsec.jose.JwsAlgorithm.ES256)).error(error)
                .resourceMetadata(app.config.origin.resolve("/.well-known/oauth-protected-resource"+resource.getRawPath()))
                .scopes(error==null?IssuerConfig.SCOPES.stream().sorted().toList():List.of(scope))
                .allowInsecureLoopback(app.config.loopback).build().getHeaderValue();
    }
    private @NonNull McpAdmissionDecision proofChallenge(@NonNull DpopError error,@NonNull String scope,@NonNull URI resource) {
        return refused(error.getStatusCode(),List.of(proofHeader(error,scope,resource)));
    }
    private static @NonNull McpAdmissionDecision refused(int status,@NonNull List<@NonNull String> fields) {
        return McpAdmissionDecision.rejected(McpAdmissionRejection.withStatusCodeAndError(status,McpJsonRpcError.fromApplication(-31901,"Credential or permission required"))
                .headers(Map.of("WWW-Authenticate",fields)).build());
    }
    private static @NonNull McpAdmissionDecision fixed(int status,@NonNull String message) {
        return McpAdmissionDecision.rejected(McpAdmissionRejection.withStatusCodeAndError(status,McpJsonRpcError.fromApplication(-31903,message)).build());
    }
    static final class Principal {
        final String kind,partition;
        final Set<String> scopes;
        Principal(@NonNull String kind,@NonNull Set<@NonNull String> scopes,@NonNull String partition) {
            this.kind=kind;
            this.scopes=Set.copyOf(scopes);
            this.partition=partition;
        }
        @Override public @NonNull String toString() {return "IssuerPrincipal{<redacted>}";}
    }
}
