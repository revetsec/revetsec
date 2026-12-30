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

import com.revetsec.oauth.ProtectedResourceDocument;
import com.revetsec.oauth.ProtectedResourceDocumentParseResult;
import com.revetsec.oauth.ProtectedResourceMetadata;
import com.revetsec.oauth.ResourceChallenge;
import com.revetsec.oauth.ResourceChallengeParseResult;
import com.revetsec.oauth.ResourceDiscoveryOptions;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/** The caller supplies a trusted registration and exact network destinations independently of the API response. */
final class ResourceDiscovery {
    private static final int MAX_BYTES=262144;
    private final @NonNull URI api;
    private final @NonNull Set<@NonNull String> allowed;
    private final @NonNull String issuer;
    private final @Nullable URI root;
    private final ResourceChallenge.@NonNull Scheme scheme;
    private final @NonNull ResourceDiscoveryOptions options;

    ResourceDiscovery(@NonNull URI api,@NonNull Set<@NonNull String> allowed,@NonNull String issuer,
            @Nullable URI root,ResourceChallenge.@NonNull Scheme scheme,boolean local) {
        this.api=api;
        this.allowed=Set.copyOf(allowed);
        this.issuer=issuer;
        this.root=root;
        this.scheme=scheme;
        this.options=ResourceDiscoveryOptions.builder().allowInsecureLoopback(local).build();
        if(root!=null && !root.toString().equals(api.getScheme()+"://"+api.getRawAuthority())) throw new IllegalArgumentException();
    }

    record Selection(@NonNull URI resource,@NonNull String issuer,@NonNull List<@NonNull String> scopes) {
        @Override public @NonNull String toString() { return "Selection{<redacted>}"; }
    }
    interface Fetch {
        /** Empty only for 404 or 410. */
        @NonNull Optional<@NonNull String> get(@NonNull URI destination,long end) throws IOException,InterruptedException;
    }

    @NonNull Selection discover(@NonNull URI actual,int status,@NonNull List<@NonNull String> fields,@NonNull Fetch fetch)
            throws IOException,InterruptedException {
        long end=System.nanoTime()+Duration.ofSeconds(5).toNanos();
        if(status!=401 || !actual.toString().equals(api.toString())) throw refused();
        if(!(ResourceChallenge.fromHeaderValuesResult(fields,options) instanceof ResourceChallengeParseResult.Succeeded parsed))
            throw refused();
        // This deployment considers both schemes for conflict detection and requires its configured scheme.
        var challenges=parsed.getChallenges();
        var hints=challenges.stream().flatMap(c->c.getResourceMetadata().stream()).map(URI::toString).distinct().toList();
        if(hints.size()>1) throw refused();
        var match=challenges.stream().filter(c->c.getScheme()==scheme)
                .filter(c->hints.isEmpty() || c.getResourceMetadata().isPresent()).toList();
        if(match.size()>1 || (!challenges.isEmpty() && match.isEmpty())) throw refused();
        ResourceChallenge selected=match.isEmpty()?null:match.getFirst();
        if(selected!=null && (selected.getError().isPresent()
                || selected.getDpopAlgorithms().map(a->!a.contains("ES256")).orElse(false))) throw refused();
        URI expected=api;
        URI location=hints.isEmpty()?wellKnown(api):URI.create(hints.getFirst());
        Optional<String> body=read(location,fetch,end);
        if(body.isEmpty() && hints.isEmpty() && root!=null) {
            URI fallback=wellKnown(root);
            if(!fallback.toString().equals(location.toString())) {
                expected=root;
                body=read(fallback,fetch,end);
            }
        }
        var result=ProtectedResourceDocument.fromJsonResult(expected,body.orElseThrow(ResourceDiscovery::refused),options);
        if(!(result instanceof ProtectedResourceDocumentParseResult.Succeeded success)) throw refused();
        ProtectedResourceDocument document=success.getDocument();
        if(!document.getAuthorizationServers().contains(issuer)) throw refused();
        if(scheme==ResourceChallenge.Scheme.BEARER) {
            // The local bearer registration expressly permits headers when methods are omitted.
            if(document.isDpopBoundAccessTokensRequired()
                    || document.getBearerMethodsSupported().map(m->!m.contains("header")).orElse(false)) throw refused();
        } else if(document.getDpopSigningAlgValuesSupported().map(a->!a.contains("ES256")).orElse(false)) throw refused();
        var scopes=selected==null || selected.getScopes().isEmpty()?document.getScopesSupported():selected.getScopes();
        if(!IssuerConfig.SCOPES.containsAll(scopes) || end-System.nanoTime()<=0) throw refused();
        return new Selection(document.getResource(),issuer,scopes);
    }

    private @NonNull URI wellKnown(@NonNull URI resource) {
        return ProtectedResourceMetadata.withResource(resource).allowInsecureLoopback(options.isInsecureLoopbackAllowed()).build().getWellKnownUri();
    }

    private @NonNull Optional<@NonNull String> read(@NonNull URI uri,@NonNull Fetch fetch,long end) throws IOException,InterruptedException {
        if(!allowed.contains(uri.toString()) || end-System.nanoTime()<=0) throw refused();
        return fetch.get(uri,end);
    }

    /** Dedicated credential-free client for the local numeric-loopback demo. */
    static @NonNull Fetch loopbackReader() {
        HttpClient client=HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
                .proxy(HttpClient.Builder.NO_PROXY).connectTimeout(Duration.ofSeconds(2)).build();
        return (destination,end)->{
            if(!"127.0.0.1".equals(destination.getHost())) throw refused();
            long left=end-System.nanoTime();
            if(left<=0) throw refused();
            var request=HttpRequest.newBuilder(destination).timeout(Duration.ofNanos(left)).header("Accept","application/json").GET().build();
            var result=client.sendAsync(request,HttpResponse.BodyHandlers.ofInputStream());
            try {
                var response=result.get(Math.max(1,end-System.nanoTime()),TimeUnit.NANOSECONDS);
                try(var worker=java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor(); var input=response.body()) {
                    if(response.statusCode()==404 || response.statusCode()==410) return Optional.empty();
                    var types=response.headers().allValues("Content-Type");
                    if(response.statusCode()!=200 || types.size()!=1
                            || !types.getFirst().split(";",2)[0].strip().equalsIgnoreCase("application/json")) throw refused();
                    var bytes=worker.submit(()->input.readNBytes(MAX_BYTES+1));
                    byte[] data=bytes.get(Math.max(1,end-System.nanoTime()),TimeUnit.NANOSECONDS);
                    if(data.length>MAX_BYTES) throw refused();
                    return Optional.of(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data)).toString());
                }
            } catch(java.util.concurrent.TimeoutException | java.util.concurrent.ExecutionException failure) {
                throw new IOException("Metadata retrieval failed.");
            } finally { result.cancel(true); }
        };
    }
    private static @NonNull IOException refused() { return new IOException("Resource discovery refused."); }
}
