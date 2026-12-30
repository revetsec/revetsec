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

import com.revetsec.BrowserRequestOriginPolicy;
import com.revetsec.BrowserRequestOriginResult;
import com.revetsec.SealingKey;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.StateSealer;
import com.revetsec.oauth.server.*;
import com.revetsec.oauth.ProtectedResourceMetadata;
import com.revetsec.soklet.SokletOAuthAuthorizationServer;
import com.revetsec.soklet.SokletRequestResult;
import com.revetsec.soklet.SokletBrowserRequestOrigins;
import com.soklet.*;
import com.soklet.annotation.GET;
import com.soklet.annotation.HEAD;
import com.soklet.annotation.POST;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/** App-owned routes, fixed demo account and consent. Library results are emitted without re-serialization. */
public final class IssuerResources {
    enum StartupMode { FRESH, ESTABLISHED }
    final IssuerConfig config;
    final OAuthAuthorizationServer server;
    final BrowserSessionStore sessions;
    final BrowserRequestOriginPolicy browserOriginPolicy;
    final BrowserRequestOriginPolicy nonBrowserCompatibleOriginPolicy;
    final StartupMode startupMode;
    final byte @NonNull [] admissionPartitionKey;
    IssuerResources(@NonNull IssuerConfig config,@NonNull Clock clock) throws java.security.GeneralSecurityException {
        this(config,clock,new VolatileStore(2048,4_194_304));
    }
    IssuerResources(@NonNull IssuerConfig config,@NonNull Clock clock,@NonNull OAuthAuthorizationServerStore store) throws java.security.GeneralSecurityException {
        this(config,clock,store,freshSigningKeys(clock),freshSealer(),StartupMode.FRESH);
    }
    IssuerResources(@NonNull IssuerConfig config,@NonNull Clock clock,@NonNull OAuthAuthorizationServerStore store,
            @NonNull OAuthIssuerKeyProvider keys,@NonNull StateSealer sealer,@NonNull StartupMode startupMode) {
        this(config,clock,store,keys,sealer,startupMode,freshPartitionKey(startupMode));
    }
    IssuerResources(@NonNull IssuerConfig config,@NonNull Clock clock,@NonNull OAuthAuthorizationServerStore store,
            @NonNull OAuthIssuerKeyProvider keys,@NonNull StateSealer sealer,@NonNull StartupMode startupMode,
            byte @NonNull [] admissionPartitionKey) {
        this(config,clock,store,keys,sealer,startupMode,admissionPartitionKey,
                new BrowserSessions(clock,64,config.origin.getScheme().equals("https")));
    }
    IssuerResources(@NonNull IssuerConfig config,@NonNull Clock clock,@NonNull OAuthAuthorizationServerStore store,
            @NonNull OAuthIssuerKeyProvider keys,@NonNull StateSealer sealer,@NonNull StartupMode startupMode,
            byte @NonNull [] admissionPartitionKey,@NonNull BrowserSessionStore sessions) {
        this.config=java.util.Objects.requireNonNull(config);
        this.browserOriginPolicy=BrowserRequestOriginPolicy.withAllowedOrigins(Set.of(config.origin))
                .allowInsecureLoopback(config.loopback).build();
        this.nonBrowserCompatibleOriginPolicy=BrowserRequestOriginPolicy.withAllowedOrigins(Set.of(config.origin))
                .allowInsecureLoopback(config.loopback).allowMissingMetadata(true).build();
        this.startupMode=java.util.Objects.requireNonNull(startupMode);
        java.util.Objects.requireNonNull(store);java.util.Objects.requireNonNull(keys);java.util.Objects.requireNonNull(sealer);
        if(java.util.Objects.requireNonNull(admissionPartitionKey).length!=32) throw new IllegalArgumentException("Admission partition key must be 32 bytes.");
        this.admissionPartitionKey=admissionPartitionKey.clone();
        this.sessions=java.util.Objects.requireNonNull(sessions);
        Map<String,Set<String>> resources=config.resources();
        OAuthServerClientAuthentication confidential=OAuthServerClientAuthentication.fromClientSecretVerifier((id,secret,budget) -> {
            if(budget.isZero() || budget.isNegative() || Thread.currentThread().isInterrupted()) return false;
            String expected=id.equals("demo-confidential")?config.clientKey:id.equals("resource-client")?config.resourceKey:"";
            return !expected.isEmpty() && java.security.MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),secret);
        });
        OAuthServerClientRegistration publicClient=OAuthServerClientRegistration.withClientId("demo-public")
                .clientName("Local public client").redirectUris(List.of(config.redirect)).allowedScopesByResource(resources).refreshTokenPermitted(true)
                .configurationVersion("demo-v1").build();
        OAuthServerClientRegistration privateClient=OAuthServerClientRegistration.withClientId("demo-confidential")
                .clientName("Local confidential client").redirectUris(List.of(config.redirect)).allowedScopesByResource(resources).refreshTokenPermitted(true)
                .identityAssertionPermitted(config.identityAssertionPolicy.getEnabled())
                .authentication(confidential).configurationVersion("demo-v1").build();
        OAuthServerClientRegistration resourceClient=OAuthServerClientRegistration.withClientId("resource-client")
                .authorizationCodePermitted(false).authentication(confidential).introspectionResources(resources.keySet())
                .configurationVersion("demo-v1").build();
        var registered=new java.util.HashMap<>(Map.of("demo-public",publicClient,"demo-confidential",privateClient,"resource-client",resourceClient));
        Map<String,Set<String>> machineResources=Map.of(config.resource.toString(),IssuerConfig.SCOPES);
        String machineSecret=config.machineSecret;
        if(machineSecret!=null) {
            var method=OAuthServerClientAuthentication.fromClientSecretVerifier((id,value,budget) ->
                    id.equals("demo-machine") && !budget.isNegative() && !budget.isZero() && !Thread.currentThread().isInterrupted()
                    && java.security.MessageDigest.isEqual(machineSecret.getBytes(StandardCharsets.US_ASCII),value));
            registered.put("demo-machine",machine("demo-machine",machineResources,method));
        }
        if(config.machineKeys!=null) {
            var method=OAuthServerClientAuthentication.fromJwksSource(StaticJwksSource.fromJwks(config.machineKeys));
            registered.put("demo-signer",machine("demo-signer",machineResources,method));
        }
        var clients=Map.copyOf(registered);
        OAuthAuthorizationServer.Builder serverBuilder=OAuthAuthorizationServer.withIssuer(config.origin.toString())
                .authorizationEndpoint(config.origin.resolve("/authorize")).tokenEndpoint(config.origin.resolve("/token"))
                .jwksEndpoint(config.origin.resolve("/jwks")).revocationEndpoint(config.origin.resolve("/revoke"))
                .introspectionEndpoint(config.origin.resolve("/introspect"))
                .clientRepository((id,budget) -> Optional.ofNullable(clients.get(id)))
                .store(store).stateSealer(sealer).signingKeys(keys).resources(resources)
                .grantPolicy((context,budget) -> IssuerConfig.SUBJECT.equals(context.getSubject())
                        ? OAuthAuthorizationDecision.withSubject(context.getSubject()).authorizedScopesByResource(context.getAuthorizedScopesByResource())
                                .refreshTokenPermitted(context.isRefreshTokenPermitted()).build()
                        : OAuthAuthorizationDecision.deniedInstance())
                .clientMetadataPolicy(config.metadataPolicy).identityAssertionPolicy(config.identityAssertionPolicy).clock(clock).clockSkew(Duration.ZERO).publicMetadataHttpCacheMaxAge(Duration.ZERO).accessTokenLifetime(Duration.ofMinutes(2)).refreshTokensEnabled(true)
                .allowInsecureLoopback(config.loopback)
                // Installed MCP clients listen on this computer. Their metadata documents list 127.0.0.1, localhost with a
                // fixed port, or localhost without a port, and a document that lists a form left off here is refused whole.
                .allowNativeLoopbackRedirects(true).allowLocalhostRedirects(true).allowLocalhostAnyPortRedirects(true);
        if(machineSecret!=null || config.machineKeys!=null)
            serverBuilder.clientCredentialsResources(machineResources).sharedResources(machineResources.keySet());
        if(config.machineKeys!=null) serverBuilder.clientAssertionAlgorithms(Set.of(JwsAlgorithm.RS256,JwsAlgorithm.ES256));
        if(config.dpop) {
            var targets=new java.util.LinkedHashMap<String,URI>();
            resources.keySet().forEach(id -> targets.put(id,URI.create(id).resolve("/")));
            serverBuilder.dpopPolicy(com.revetsec.oauth.server.OAuthIssuerDpopPolicy
                    .withReplayCache(com.revetsec.oauth.InMemoryDpopReplayCache.fromDefaults())
                    .publicOriginsByResource(targets).build());
        }
        var diagnostics=serverBuilder.configurationDiagnostics();
        if(!diagnostics.isEmpty()) throw new IllegalStateException("Issuer builder configuration: "+diagnostics);
        this.server=serverBuilder.build();
        if(startupMode==StartupMode.FRESH) {
            if(server.initializeFreshIssuer().getStatus()!=OAuthStoreCommitStatus.COMMITTED) throw new IllegalStateException("Fresh demo store initialization failed.");
            server.establishNewSubject(IssuerConfig.SUBJECT);
        }
        server.warmUp();
    }
    private static @NonNull OAuthServerClientRegistration machine(@NonNull String id,
            @NonNull Map<@NonNull String,@NonNull Set<@NonNull String>> resources,@NonNull OAuthServerClientAuthentication authentication) {
        return OAuthServerClientRegistration.withClientId(id).configurationVersion("machine-v1")
                .authorizationCodePermitted(false).clientCredentialsPermitted(true).authentication(authentication)
                .allowedScopesByResource(resources).build();
    }
    private static @NonNull OAuthIssuerKeyProvider freshSigningKeys(@NonNull Clock clock) throws java.security.GeneralSecurityException {
        KeyPairGenerator generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);KeyPair pair=generator.generateKeyPair();
        return OAuthIssuerKeyProvider.fromSnapshot(OAuthIssuerKeySnapshot.withActiveKey(
                OAuthIssuerSigningKey.fromRsaKeyPair(LocalInputs.randomId(),pair.getPrivate(),pair.getPublic())).generation(LocalInputs.randomId()).publishedAt(clock.instant()).build());
    }
    private static @NonNull StateSealer freshSealer() {
        return StateSealer.withActiveKey(SealingKey.fromBase64("demo-seal",Base64.getEncoder().encodeToString(LocalInputs.randomBytes()))).build();
    }
    private static byte @NonNull [] freshPartitionKey(@NonNull StartupMode mode) {
        if(mode!=StartupMode.FRESH) throw new IllegalArgumentException("Established issuer requires an application-owned admission partition key.");
        return LocalInputs.randomBytes();
    }
    @GET("/") public @NonNull MarshaledResponse index(@NonNull Request request) {
        if(!issuerHost(request)) return fixed(403,"Request denied.");
        String state=startupMode==StartupMode.FRESH
                ?"This local application has one demo account and new issuer state. The default launcher uses a volatile store and discards sessions, keys and grants at restart."
                :"This local application has one demo account. Browser sessions, issuer grants and keys use the supplied application backends.";
        return page("Self-issued MCP Playground","<p>Use a preregistered OAuth client with <code>demo-public</code> or <code>demo-confidential</code>. "
                +state+"</p>");
    }
    @GET("/.well-known/oauth-authorization-server") @HEAD("/.well-known/oauth-authorization-server")
    public @NonNull MarshaledResponse metadata(@NonNull Request request) {
        return issuerHost(request)?SokletOAuthAuthorizationServer.responseFor(server.metadataResponse(request.getHttpMethod().name())):fixed(403,"Request denied.");
    }
    @GET("/jwks") @HEAD("/jwks") public @NonNull MarshaledResponse jwks(@NonNull Request request) {
        if(!issuerHost(request)) return fixed(403,"Request denied.");
        try {return SokletOAuthAuthorizationServer.responseFor(server.jwksResponse(request.getHttpMethod().name()));}
        catch(OAuthServerException failure) {return failure(failure);}
    }
    @GET("/.well-known/oauth-protected-resource/mcp")
    public @NonNull MarshaledResponse resourceMetadata(@NonNull Request request) {
        if(!issuerHost(request)) return fixed(403,"Request denied.");
        return resourceMetadataFor(config.resource);
    }
    @GET("/.well-known/oauth-protected-resource/mcp-second")
    public @NonNull MarshaledResponse secondResourceMetadata(@NonNull Request request) {
        if(!issuerHost(request)) return fixed(403,"Request denied.");
        return config.secondResourceEnabled?resourceMetadataFor(config.resource.resolve("/mcp-second")):fixed(404,"Resource not configured.");
    }
    private @NonNull MarshaledResponse resourceMetadataFor(@NonNull URI resource) {
        var metadata=ProtectedResourceMetadata.withResource(resource).authorizationServers(List.of(config.origin.toString()))
                .scopesSupported(config.resources().get(resource.toString()).stream().sorted().toList()).allowInsecureLoopback(config.loopback);
        if(config.dpop) metadata.dpopSigningAlgorithmsSupported(Set.of(JwsAlgorithm.ES256));
        return json(metadata.build().toJson());
    }
    @GET("/authorize") public @NonNull MarshaledResponse authorize(@NonNull Request request) {
        if(!issuerHost(request)) return fixed(403,"Request denied.");
        try {
            BrowserSessions.Session session=sessions.find(request).orElse(null);
            if(session==null) {
                String query=request.getRawQuery().orElse("");
                if(!authorizationQueryAllowed(query)) return fixed(400,"Authorization request rejected.");
                return page("Start local browser session","<p>Continue to sign in and review the client request.</p>"
                        +"<form method='post' action='/session?"+LocalInputs.html(query)
                        +"'><input type='hidden' name='begin' value='1'><button>Continue</button></form>");
            }
            var read=SokletOAuthAuthorizationServer.beginAuthorizationResultFor(server,request,session.binding);
            if(!(read instanceof SokletRequestResult.Completed<OAuthAuthorizationResult> completed))
                return fixed(413,"Request body exceeds the limit.");
            OAuthAuthorizationResult result=completed.getResult();
            if(result instanceof OAuthAuthorizationResult.InteractionRequired required) {
                sessions.replacePending(session,new BrowserSessions.Pending(required.getInteraction().getInteractionValue()));
                return view(session);
            }
            return authorizationResponse(result);
        } catch(OAuthServerException failure) {return failure(failure);}
        catch(BrowserSessionUnavailableException unavailable) {return fixed(503,"Local application unavailable.");}
        catch(IllegalStateException full) {return fixed(503,"Local application unavailable.");}
    }
    /** A same-origin bootstrap creates no identity or OAuth interaction; those still require the normal flow. */
    @POST("/session") public @NonNull MarshaledResponse beginSession(@NonNull Request request) {
        String query=request.getRawQuery().orElse("");
        if(request.getHttpMethod()!=HttpMethod.POST || !sameOrigin(request) || request.isContentTooLarge()
                || !LocalInputs.headers(request,"Content-Type").equals(List.of("application/x-www-form-urlencoded"))
                || !java.util.Arrays.equals(request.getBody().orElseGet(() -> new byte[0]),"begin=1".getBytes(StandardCharsets.US_ASCII))
                || !authorizationQueryAllowed(query)) return fixed(403,"Request denied.");
        try {
            BrowserSessions.Session existing=sessions.find(request).orElse(null);
            if(existing!=null) return localRedirect("/authorize?"+query);
            BrowserSessions.Session session=sessions.begin();
            return localRedirect("/authorize?"+query).copy().cookies(List.of(sessions.cookie(session))).finish();
        } catch(IllegalStateException unavailable) {return fixed(503,"Local application unavailable.");}
    }
    private static boolean authorizationQueryAllowed(@NonNull String query) {
        return !query.isEmpty() && query.length()<=8192 && query.chars().allMatch(c -> c>=33 && c<=126 && c!='#');
    }
    @GET("/consent") public @NonNull MarshaledResponse consent(@NonNull Request request) {
        if(!issuerHost(request)) return fixed(403,"Request denied.");
        try {
            BrowserSessions.Session session=sessions.find(request).orElse(null);
            return session==null?fixed(403,"Request denied."):view(session);
        } catch(OAuthServerException failure) {return failure(failure);}
        catch(BrowserSessionUnavailableException unavailable) {return fixed(503,"Local application unavailable.");}
    }
    @POST("/login") public @NonNull MarshaledResponse login(@NonNull Request request) {
        if(!sameOrigin(request)) return fixed(403,"Request denied.");
        try {
            BrowserSessions.Session session=sessions.find(request).orElse(null);if(session==null) return fixed(403,"Request denied.");
            BrowserSessions.Pending selected=session.pending.get();
            Map<String,String> form=LocalInputs.form(request,Set.of("csrf","flow","key"));
            if(selected==null || !LocalInputs.matches(selected.nonce,form.get("flow")) || !LocalInputs.matches(session.csrf,form.get("csrf")) || !LocalInputs.matches(config.loginKey,form.get("key"))) return fixed(403,"Request denied.");
            BrowserSessions.Session rotated=sessions.login(session,selected);
            return localRedirect("/consent").copy().cookies(List.of(sessions.cookie(rotated))).finish();
        } catch(IllegalArgumentException bad) {return fixed(403,"Request denied.");}
        catch(BrowserSessionUnavailableException unavailable) {return fixed(503,"Local application unavailable.");}
        catch(IllegalStateException expired) {return fixed(403,"Request denied.");}
    }
    @POST("/consent") public @NonNull MarshaledResponse complete(@NonNull Request request) {
        if(!sameOrigin(request)) return fixed(403,"Request denied.");
        try {
            BrowserSessions.Session session=sessions.find(request).orElse(null);
            if(session==null || !session.authenticated) return fixed(403,"Request denied.");
            BrowserSessions.Pending selected=session.pending.get();
            Map<String,String> form=LocalInputs.form(request,Set.of("csrf","flow","decision"));
            if(selected==null || !LocalInputs.matches(selected.nonce,form.get("flow")) || !LocalInputs.matches(session.csrf,form.get("csrf")) || !Set.of("approve","deny").contains(form.getOrDefault("decision",""))) return fixed(403,"Request denied.");
            if(!sessions.claimPending(session,selected)) return fixed(403,"Request denied.");
            OAuthAuthorizationResult checked=server.resumeAuthorizationResult(selected.handle,session.binding);
            if(!(checked instanceof OAuthAuthorizationResult.InteractionRequired required)) return authorizationResponse(checked);
            OAuthAuthorizationDecision decision=form.get("decision").equals("deny")?OAuthAuthorizationDecision.deniedInstance()
                    :OAuthAuthorizationDecision.withSubject(IssuerConfig.SUBJECT).authorizedScopesByResource(required.getInteraction().getRequestedScopesByResource())
                            .refreshTokenPermitted(true).build();
            OAuthAuthorizationResult result=server.completeAuthorizationResult(selected.handle,session.binding,decision);
            return authorizationResponse(result);
        } catch(IllegalArgumentException bad) {return fixed(403,"Request denied.");}
        catch(BrowserSessionUnavailableException unavailable) {return fixed(503,"Local application unavailable.");}
        catch(OAuthServerException failure) {return failure(failure);}
    }
    @POST("/logout") public @NonNull MarshaledResponse logout(@NonNull Request request) {
        if(!sameOrigin(request)) return fixed(403,"Request denied.");
        try {
            BrowserSessions.Session session=sessions.find(request).orElse(null);if(session==null) return fixed(403,"Request denied.");
            if(!LocalInputs.matches(session.csrf,LocalInputs.form(request,Set.of("csrf")).get("csrf"))) return fixed(403,"Request denied.");
            sessions.remove(session);return fixed(200,"Browser session ended; issued grants require OAuth revocation.");
        } catch(IllegalArgumentException bad) {return fixed(403,"Request denied.");}
        catch(BrowserSessionUnavailableException unavailable) {return fixed(503,"Local application unavailable.");}
    }
    @POST("/token") public @NonNull MarshaledResponse token(@NonNull Request request) {
        if(!issuerHost(request)) return fixed(403,"Request denied.");
        try {var read=SokletOAuthAuthorizationServer.tokenResultFor(server,request);
            if(!(read instanceof SokletRequestResult.Completed<OAuthTokenResult> completed))
                return fixed(413,"Request body exceeds the limit.");
            OAuthTokenResult result=completed.getResult();
            return SokletOAuthAuthorizationServer.responseFor(result instanceof OAuthTokenResult.Succeeded s?s.getResponse():((OAuthTokenResult.Rejected)result).getResponse());}
        catch(OAuthServerException failure) {return failure(failure);}
    }
    @POST("/revoke") public @NonNull MarshaledResponse revoke(@NonNull Request request) {
        if(!issuerHost(request)) return fixed(403,"Request denied.");
        try {var read=SokletOAuthAuthorizationServer.revocationResultFor(server,request);
            if(!(read instanceof SokletRequestResult.Completed<OAuthRevocationResult> completed))
                return fixed(413,"Request body exceeds the limit.");
            OAuthRevocationResult result=completed.getResult();
            return SokletOAuthAuthorizationServer.responseFor(result instanceof OAuthRevocationResult.Succeeded s?s.getResponse():((OAuthRevocationResult.Rejected)result).getResponse());}
        catch(OAuthServerException failure) {return failure(failure);}
    }
    @POST("/introspect") public @NonNull MarshaledResponse introspect(@NonNull Request request) {
        if(!issuerHost(request)) return fixed(403,"Request denied.");
        try {var read=SokletOAuthAuthorizationServer.introspectionResultFor(server,request);
            if(!(read instanceof SokletRequestResult.Completed<OAuthIntrospectionResult> completed))
                return fixed(413,"Request body exceeds the limit.");
            OAuthIntrospectionResult result=completed.getResult();
            return SokletOAuthAuthorizationServer.responseFor(result instanceof OAuthIntrospectionResult.Succeeded s?s.getResponse():((OAuthIntrospectionResult.Rejected)result).getResponse());}
        catch(OAuthServerException failure) {return failure(failure);}
    }
    private @NonNull MarshaledResponse view(BrowserSessions.@NonNull Session session) {
        BrowserSessions.Pending selected=session.pending.get();
        if(selected==null) return fixed(403,"Request denied.");
        OAuthAuthorizationResult result=server.resumeAuthorizationResult(selected.handle,session.binding);
        if(!(result instanceof OAuthAuthorizationResult.InteractionRequired required)) return authorizationResponse(result);
        OAuthServerInteraction interaction=required.getInteraction();
        String details="<p>Client: "+LocalInputs.html(interaction.getClientName().orElse(interaction.getClientId()))+"</p><p>Return destination: "
                +LocalInputs.html(interaction.getRedirectUri().toString())+"</p><p>Requested scopes: "+LocalInputs.html(interaction.getRequestedScopesByResource().toString())+"</p>";
        String csrf="<input type='hidden' name='csrf' value='"+LocalInputs.html(session.csrf)+"'><input type='hidden' name='flow' value='"+LocalInputs.html(selected.nonce)+"'>";
        if(!session.authenticated) return page("Demo login",details+"<form method='post' action='/login'>"+csrf
                +"<label>Local demo access key <input type='password' name='key' autocomplete='off' maxlength='43' required></label><button>Sign in</button></form>");
        return page("Consent",details+"<form method='post' action='/consent'>"+csrf
                +"<button name='decision' value='approve'>Approve</button><button name='decision' value='deny'>Deny</button></form>").copy().headers(headers -> headers.put("Content-Security-Policy",List.of(
                        "default-src 'none'; form-action 'self'"+("[::1]".equals(interaction.getRedirectUri().getHost())?"":" "+interaction.getRedirectUri().getScheme()+"://"+interaction.getRedirectUri().getRawAuthority())+"; frame-ancestors 'none'; base-uri 'none'"))).finish();
    }
    private @NonNull MarshaledResponse authorizationResponse(@NonNull OAuthAuthorizationResult result) {
        OAuthServerResponse response;
        if(result instanceof OAuthAuthorizationResult.Completed r) response=r.getResponse();
        else if(result instanceof OAuthAuthorizationResult.Denied r) response=r.getResponse();
        else if(result instanceof OAuthAuthorizationResult.Rejected r) response=r.getResponse();
        else throw new IllegalStateException("Interaction requires application rendering.");
        // CSP host-source cannot express an IPv6 literal. An explicit link is a normal
        // navigation, so consent forms stay same-origin without a broad HTTP exception.
        URI destination=response.getLocationWithCredentials().orElse(null);
        if(destination!=null && destination.getScheme().equals("http") && "[::1]".equals(destination.getHost()))
            return page("Return to application","<p>Return to the checked application to finish authorization.</p><a id='native-return' rel='noreferrer' href='"
                    +LocalInputs.html(destination.toString())+"'>Return to application</a>").copy()
                    .headers(headers -> headers.put("Referrer-Policy",List.of("no-referrer"))).finish();
        return SokletOAuthAuthorizationServer.responseFor(response);
    }
    private @NonNull MarshaledResponse failure(@NonNull OAuthServerException failure) {return SokletOAuthAuthorizationServer.responseFor(server.responseForFailure(failure));}
    private boolean issuerHost(@NonNull Request request) {return LocalInputs.headers(request,"Host").equals(List.of(config.origin.getRawAuthority()));}
    private boolean sameOrigin(@NonNull Request request) {return issuerHost(request) && SokletBrowserRequestOrigins.browserRequestOriginResultFor(browserOriginPolicy,request) instanceof BrowserRequestOriginResult.Allowed;}
    boolean browserOriginCompatible(@NonNull Request request) {return SokletBrowserRequestOrigins.browserRequestOriginResultFor(nonBrowserCompatibleOriginPolicy,request) instanceof BrowserRequestOriginResult.Allowed;}
    private static @NonNull MarshaledResponse localRedirect(@NonNull String path) {
        return MarshaledResponse.withStatusCode(303).headers(Map.of("Location",List.of(path),"Cache-Control",List.of("no-store"),"Referrer-Policy",List.of("no-referrer"))).build();
    }
    static @NonNull MarshaledResponse fixed(int status,@NonNull String text) {return response(status,text,"text/plain; charset=UTF-8");}
    private static @NonNull MarshaledResponse json(@NonNull String text) {return response(200,text,"application/json");}
    private static @NonNull MarshaledResponse page(@NonNull String title,@NonNull String content) {
        return response(200,"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>"+LocalInputs.html(title)
                +"</title></head><body><h1>"+LocalInputs.html(title)+"</h1>"+content+"</body></html>","text/html; charset=UTF-8")
                .copy().headers(headers -> headers.put("Referrer-Policy",List.of("same-origin"))).finish();
    }
    private static @NonNull MarshaledResponse response(int status,@NonNull String text,@NonNull String type) {
        return MarshaledResponse.withStatusCode(status).headers(Map.of("Content-Type",List.of(type),"Cache-Control",List.of("no-store"),
                "Pragma",List.of("no-cache"),"Referrer-Policy",List.of("no-referrer"),"X-Content-Type-Options",List.of("nosniff"),
                "Content-Security-Policy",List.of("default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")))
                .body(text.getBytes(StandardCharsets.UTF_8)).build();
    }
}
