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

import java.util.Collection;
import java.util.List;
import java.util.stream.IntStream;

/**
 * The transport hints of one credential, stored as one bit per known name. They are unsigned page input that only
 * helps a browser to choose what to show, so they never decide whether a credential is accepted.
 */
final class WebAuthnTransports {
    /** Send no hint, so the browser tries every transport. */
    static final int UNKNOWN = 0;
    /** The position of a name is its stored bit. Append only. */
    private static final @NonNull List<@NonNull String> NAMES =
            List.of("ble", "hybrid", "internal", "nfc", "smart-card", "usb");

    private WebAuthnTransports() { }

    /** A name that this version does not know makes the whole hint unknown: a partial hint could hide a working key. */
    static int fromNames(@NonNull Collection<@NonNull String> names) {
        int bits = UNKNOWN;
        for (String name : names) {
            int position = NAMES.indexOf(name);
            if (position < 0) return UNKNOWN;
            bits |= 1 << position;
        }
        return bits;
    }

    static boolean isValid(int bits) { return bits >= 0 && bits < 1 << NAMES.size(); }

    static @NonNull List<@NonNull String> names(int bits) {
        if (!isValid(bits)) throw new IllegalArgumentException("Invalid WebAuthn transports");
        return IntStream.range(0, NAMES.size()).filter(position -> (bits & 1 << position) != 0)
                .mapToObj(NAMES::get).toList();
    }
}
