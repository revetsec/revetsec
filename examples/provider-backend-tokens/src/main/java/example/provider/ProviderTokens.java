/* Copyright 2026 Revetware LLC. Licensed under Apache-2.0. */
package example.provider;

import com.revetsec.jose.JwksSource;
import com.revetsec.oidc.BackendIdTokenResult;
import com.revetsec.oidc.BackendIdTokenValidator;
import com.revetsec.oidc.BackendIdentity;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.time.Clock;
import java.time.Duration;

/** Trusted profile selection. Login attempts and session admission stay in BackendApplication. */
final class ProviderTokens {
    /** The library's default allowance for clock differences between hosts. The validators and the final session check both use it. */
    static final @NonNull Duration CLOCK_SKEW=Duration.ofSeconds(60);
    static final @NonNull String GOOGLE="https://accounts.google.com",GOOGLE_LEGACY="accounts.google.com",APPLE="https://appleid.apple.com";
    private final @NonNull BackendIdTokenValidator google,apple;

    ProviderTokens(BackendApplication.@NonNull Configuration config,@Nullable JwksSource googleKeys,
            @Nullable JwksSource legacyKeys,@Nullable JwksSource appleKeys,@NonNull Clock clock){
        this.google=BackendIdTokenValidator.withGoogleWebClientId(config.googleClientId())
                .hostedDomain(config.googleHostedDomain()).googleJwksSources(googleKeys,legacyKeys).clock(clock).build();
        this.apple=BackendIdTokenValidator.withAppleBundleId(config.appleAppId()).jwksSource(appleKeys).clock(clock).build();
    }

    static @NonNull ProviderTokens production(BackendApplication.@NonNull Configuration config,@NonNull Clock clock){
        return new ProviderTokens(config,null,null,null,clock);
    }

    @Nullable BackendIdentity validate(BackendApplication.@NonNull Provider provider,@NonNull String compact,
            @NonNull String nonce,BackendApplication.@NonNull Budget budget){
        budget.beforeKeyWork();
        BackendIdTokenValidator validator=provider==BackendApplication.Provider.GOOGLE?this.google:this.apple;
        BackendIdTokenResult result=validator.validateResult(compact,nonce,budget.remaining());
        budget.check();
        return result instanceof BackendIdTokenResult.Succeeded verified?verified.getIdentity():null;
    }
    @Override public @NonNull String toString(){return "ProviderTokens{<redacted>}";}
}
