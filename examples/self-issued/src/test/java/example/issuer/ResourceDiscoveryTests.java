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

import com.revetsec.oauth.ResourceChallenge;
import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class ResourceDiscoveryTests {
    private static final URI API=URI.create("https://api.example/mcp");
    private static final URI ROOT=URI.create("https://api.example");
    private static final String ISSUER="https://id.example",HINT="https://metadata.example/resource";
    private static final String WELL=ROOT+"/.well-known/oauth-protected-resource";
    private static final String BEARER="Bearer resource_metadata=\""+HINT+"\"";
    private static final String DPOP="DPoP resource_metadata=\""+HINT+"\"";
    private static final String BODY="{\"resource\":\""+API+"\",\"authorization_servers\":[\""+ISSUER+"\"]}";
    private final ResourceDiscovery reader=new ResourceDiscovery(API,Set.of(HINT,WELL+"/mcp",WELL),ISSUER,ROOT,ResourceChallenge.Scheme.BEARER,false);

    @Test void conflictsAndIneligibleHintsStopBeforeFetching() {
        String other=DPOP.replace("metadata.example","METADATA.example");
        var calls=new AtomicInteger();
        for(var fields:List.of(List.of(BEARER,other),List.of(other,BEARER),List.of(BEARER,BEARER),List.of("Bearer",DPOP),
                List.of("Bearer error=invalid_token"),List.of("Bearer scope=\"x"),List.of(BEARER.replace("resource\"","other\"")))) {
            assertThrows(IOException.class,()->reader.discover(API,401,fields,(url,end)->{
                calls.incrementAndGet();
                return Optional.of(BODY);
            }));
        }
        assertEquals(0,calls.get());
    }

    @Test void rootRequiresExplicitMappingAndFreshExactIdentity() throws Exception {
        var seen=new ArrayList<String>();
        var root=reader.discover(API,401,List.of("Bearer"),(url,end)->{
            seen.add(url.toString());
            return seen.size()==1?Optional.empty():Optional.of(BODY.replace(API.toString(),ROOT.toString()));
        });
        assertEquals(ROOT,root.resource());
        assertEquals(List.of(WELL+"/mcp",WELL),seen);
        var strict=new ResourceDiscovery(API,Set.of(WELL+"/mcp",WELL),ISSUER,null,ResourceChallenge.Scheme.BEARER,false);
        assertThrows(IOException.class,()->strict.discover(API,401,List.of(),(url,end)->Optional.empty()));
        assertThrows(IOException.class,()->reader.discover(API,401,List.of(),(url,end)->
                url.toString().equals(WELL)?Optional.of(BODY):Optional.empty()));
        assertThrows(IOException.class,()->reader.discover(API,401,List.of(BEARER),(url,end)->Optional.empty()));
    }

    @Test void candidateRequiresIndependentTrustAndCompatibleMethods() throws Exception {
        var chosen=reader.discover(API,401,List.of(BEARER+", scope=\"mcp:whoami\"",DPOP),(url,end)->Optional.of(BODY));
        assertEquals(List.of("mcp:whoami"),chosen.scopes());
        for(String body:List.of(BODY.replace(ISSUER,"https://other.example"),BODY.replace("/mcp","/other"),
                BODY.replace("}",",\"bearer_methods_supported\":[]}"),BODY.replace("}",",\"dpop_bound_access_tokens_required\":true}"))) {
            assertThrows(IOException.class,()->reader.discover(API,401,List.of(BEARER),(url,end)->Optional.of(body)));
        }
        var bound=new ResourceDiscovery(API,Set.of(HINT),ISSUER,null,ResourceChallenge.Scheme.DPOP,false);
        assertThrows(IOException.class,()->bound.discover(API,401,List.of(DPOP+", algs=ES384"),(url,end)->Optional.of(BODY)));
        assertEquals(ISSUER,bound.discover(API,401,List.of(DPOP+", algs=ES256"),(url,end)->Optional.of(BODY)).issuer());
    }
}
