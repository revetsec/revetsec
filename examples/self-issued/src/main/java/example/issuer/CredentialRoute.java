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

import java.util.List;
import org.jspecify.annotations.NonNull;

/** Choose once from all materialized fields. A bad presentation never gets a second scheme. */
enum CredentialRoute {
    ABSENT, MALFORMED, BEARER, DPOP;

    static boolean proofPresentation(@NonNull List<@NonNull String> authorization,@NonNull List<@NonNull String> proofs) {
        if(authorization.isEmpty()) return !proofs.isEmpty();
        return authorization.stream().allMatch(value -> value.indexOf(',')<0 && (value.equalsIgnoreCase("DPoP")
                || value.regionMatches(true,0,"DPoP ",0,5)));
    }

    static @NonNull CredentialRoute select(@NonNull List<@NonNull String> authorization,
            @NonNull List<@NonNull String> proofs,boolean enabled) {
        if(authorization.isEmpty()) return proofs.isEmpty()?ABSENT:MALFORMED;
        if(authorization.size()!=1 || proofs.size()>1) return MALFORMED;
        var value=authorization.getFirst();
        if(value.indexOf(',')>=0) return MALFORMED;
        if(value.regionMatches(true,0,"Bearer ",0,7)) return proofs.isEmpty()?BEARER:MALFORMED;
        if(enabled && value.regionMatches(true,0,"DPoP ",0,5)) return DPOP;
        return MALFORMED;
    }
}
