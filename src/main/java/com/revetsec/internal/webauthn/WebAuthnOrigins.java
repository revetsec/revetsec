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

package com.revetsec.internal.webauthn;

import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.net.URISyntaxException;

import static java.util.Objects.requireNonNull;

/**
 * The one rule for the origins that a relying party may trust. New configuration and the origins that a stored
 * ceremony carries both use it, so neither can accept an origin that the other refuses.
 */
@ThreadSafe
public final class WebAuthnOrigins {
    /** The only RP ID without a dot, and the only one that may use plain HTTP. */
    public static final @NonNull String LOCALHOST = "localhost";
    private static final int MAXIMUM_LENGTH = 267;

    private WebAuthnOrigins() { }

    /**
     * Accepts a canonical HTTPS origin on the RP ID or a subdomain of it. For {@link #LOCALHOST} it also accepts plain
     * HTTP, but only that exact host: no subdomain and no loopback address. A default port must be omitted, because
     * browsers never send it.
     */
    public static boolean isAllowed(@NonNull String origin, @NonNull String relyingPartyId) {
        requireNonNull(origin);
        requireNonNull(relyingPartyId);
        if (origin.length() > MAXIMUM_LENGTH) return false;
        URI uri;
        try {
            uri = new URI(origin);
        } catch (URISyntaxException exception) {
            return false;
        }
        String host = uri.getHost();
        if (host == null) return false;
        boolean localhost = LOCALHOST.equals(relyingPartyId);
        boolean hostAllowed = host.equals(relyingPartyId)
                || (!localhost && host.endsWith("." + relyingPartyId) && isCanonicalDomain(host));
        boolean https = "https".equals(uri.getScheme());
        if (!hostAllowed || !(https || (localhost && "http".equals(uri.getScheme())))) return false;
        int port = uri.getPort();
        if (port == 0 || port == (https ? 443 : 80) || port > 65_535) return false;
        // Rebuilding the exact string excludes user information, a path, a query, a fragment and other spellings.
        return origin.equals((https ? "https://" : "http://") + host + (port == -1 ? "" : ":" + port));
    }

    static boolean isRelyingPartyId(@NonNull String id) {
        return LOCALHOST.equals(id) || isCanonicalDomain(id);
    }

    private static boolean isCanonicalDomain(@NonNull String id) {
        if (id.length() > 253 || id.indexOf('.') < 1 || id.endsWith("."))
            return false;
        String[] labels = id.split("\\.", -1);
        boolean ipv4 = labels.length == 4;
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63 || label.charAt(0) == '-'
                    || label.charAt(label.length() - 1) == '-')
                return false;
            boolean digits = true;
            int value = 0;
            for (int index = 0; index < label.length(); ++index) {
                char character = label.charAt(index);
                if (character >= '0' && character <= '9') {
                    if (value <= 255) value = value * 10 + (character - '0');
                } else {
                    digits = false;
                    if (!(character >= 'a' && character <= 'z') && character != '-')
                        return false;
                }
            }
            ipv4 &= digits && value <= 255;
        }
        return !ipv4;
    }
}
