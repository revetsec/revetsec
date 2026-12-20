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

import com.revetsec.jose.JwksSource;
import com.revetsec.oauth.server.OAuthAuthorizationDecision;
import com.revetsec.oauth.server.OAuthIdentityAssertionAuthorizer;
import com.revetsec.oauth.server.OAuthIdentityAssertionContext;
import com.revetsec.oauth.server.OAuthIdentityAssertionIssuer;
import com.revetsec.oauth.server.OAuthIdentityAssertionIssuerHint;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.jspecify.annotations.NonNull;

/**
 * The application's side of the identity assertion grant: one customer's connection and its accounts. A real application reads
 * both from its database. This demo trusts a fixed issuer; a real one stores a connection only after the customer proved to
 * control that issuer, and that tenant if several customers share the issuer.
 */
final class EnterpriseConnections implements OAuthIdentityAssertionAuthorizer {
    private static final String CONNECTION="acme";
    /** The same name at two providers, or in two tenants of one provider, is two people. */
    private record Person(@NonNull String connection,@NonNull String issuer,@NonNull String tenant,@NonNull String subject) {}
    private final Map<Person,String> accounts=Map.of(new Person(CONNECTION,SyntheticIdentityProvider.ISSUER,"","employee-7"),IssuerConfig.SUBJECT);
    private final Set<String> disabled=ConcurrentHashMap.newKeySet();
    private final OAuthIdentityAssertionIssuer acme;
    EnterpriseConnections(@NonNull JwksSource keys) {
        // Without jwksSource, Revetsec fetches the keys from the issuer itself, through the policy's address resolver.
        this.acme=OAuthIdentityAssertionIssuer.withIssuer(SyntheticIdentityProvider.ISSUER).connectionId(CONNECTION).jwksSource(keys).build();
    }
    @Override public @NonNull Optional<@NonNull OAuthIdentityAssertionIssuer> findIssuer(@NonNull OAuthIdentityAssertionIssuerHint hint,@NonNull Duration remainingTime) {
        // A lookup only. Nothing in the hint is checked yet.
        return hint.getIssuer().equals(SyntheticIdentityProvider.ISSUER) && hint.getTenant().isEmpty() && hint.getAudienceTenant().isEmpty()?Optional.of(acme):Optional.empty();
    }
    @Override public @NonNull OAuthAuthorizationDecision authorizeIdentityAssertion(@NonNull OAuthIdentityAssertionContext context,@NonNull Duration remainingTime) {
        String account=accounts.get(new Person(context.getConnectionId(),context.getIssuer(),context.getTenant().orElse(""),context.getSubject()));
        // This check keeps a disabled account out. Revoking its access ends only the tokens that exist at that moment.
        if(account==null || disabled.contains(account) || !context.getClientId().equals("demo-confidential")) return OAuthAuthorizationDecision.deniedInstance();
        return OAuthAuthorizationDecision.withSubject(account).authorizedScopesByResource(Map.of(context.getResource(),context.getScopes())).build();
    }
    /** Call this before {@code revokeSubject}, so that no request slips through between the two. */
    void disable(@NonNull String account) {disabled.add(account);}
    @Override public @NonNull String toString() {return "EnterpriseConnections{<redacted>}";}
}
