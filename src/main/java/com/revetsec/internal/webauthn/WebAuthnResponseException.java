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

import com.revetsec.webauthn.WebAuthnRejectionReason;
import org.jspecify.annotations.NonNull;

import static java.util.Objects.requireNonNull;

/** Fixed rejection of a browser WebAuthn JSON response or of the ceremony it answers. Internal only. */
final class WebAuthnResponseException extends Exception {
    private static final long serialVersionUID = 1L;

    private final @NonNull WebAuthnRejectionReason reason;

    /** Malformed input, the reason for most failures. */
    WebAuthnResponseException() {
        this(WebAuthnRejectionReason.MALFORMED_RESPONSE);
    }

    WebAuthnResponseException(@NonNull WebAuthnRejectionReason reason) {
        super("WebAuthn response rejected.", null, false, false);
        this.reason = requireNonNull(reason);
    }

    @NonNull WebAuthnRejectionReason reason() {
        return this.reason;
    }
}
