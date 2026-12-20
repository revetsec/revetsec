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
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Constructor grammar calibration for malformed states that authenticated record decoding must reject. */
final class WebAuthnCredentialIndexBoundaryTests {
    @Test void stateRejectsEveryIndependentHandleCountIdTransportAndOrderingBoundary() {
        byte[] handle={1};
        rejected(new byte[0],List.of());
        rejected(new byte[65],List.of());
        List<WebAuthnCredentialIndex.Entry> tooMany=new ArrayList<>();
        for(int index=0;index<=WebAuthnCredentialIndex.MAXIMUM_CREDENTIALS;index++)
            tooMany.add(entry(index));
        rejected(handle,tooMany);
        rejected(handle,List.of(entry(2),entry(1)));
        rejected(handle,List.of(entry(1),entry(1)));
        assertEquals(64,new WebAuthnCredentialIndex.State(new byte[64],tooMany.subList(0,64)).size());

        for(byte[] id:new byte[][]{new byte[0],new byte[1_024]})
            assertThrows(IllegalArgumentException.class,()->new WebAuthnCredentialIndex.Entry(id,0));
        for(int transports:new int[]{-1,64,255})
            assertThrows(IllegalArgumentException.class,
                    ()->new WebAuthnCredentialIndex.Entry(new byte[]{1},transports));
        assertEquals(63,new WebAuthnCredentialIndex.Entry(new byte[1_023],63).transports());
    }

    private static WebAuthnCredentialIndex.@NonNull Entry entry(int id) {
        return new WebAuthnCredentialIndex.Entry(new byte[]{(byte)id},0);
    }

    private static void rejected(byte @NonNull [] handle,
            @NonNull List<WebAuthnCredentialIndex.@NonNull Entry> entries) {
        assertThrows(IllegalArgumentException.class,()->new WebAuthnCredentialIndex.State(handle,entries));
    }
}
