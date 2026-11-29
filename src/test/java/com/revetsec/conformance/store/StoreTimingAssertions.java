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
package com.revetsec.conformance.store;

import com.revetsec.StoreCommitTiming;
import com.revetsec.StoreTemporalCondition;
import com.revetsec.StoreTimeObservation;
import com.revetsec.internal.StoreTimeRules;
import org.jspecify.annotations.NonNull;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class StoreTimingAssertions {
    private StoreTimingAssertions() {}

    static void assertValidated(@NonNull StoreTimeObservation observation, @NonNull StoreTemporalCondition condition,
            @NonNull StoreCommitTiming timing) {
        StoreTimeObservation.Healthy expected = assertInstanceOf(StoreTimeObservation.Healthy.class, observation);
        StoreTimeObservation.Healthy validated = timing.getValidatedTime();
        assertTrue(StoreTimeRules.sameProfile(expected, validated), "Commit receipt changed the admitted clock profile");
        Instant at = validated.getObservedAt();
        assertFalse(at.isBefore(condition.getNotBeforeInclusive()), "Commit receipt predates the inclusive floor");
        condition.getValidBeforeExclusive().ifPresent(end ->
                assertTrue(at.isBefore(end), "Commit receipt exceeds the exclusive time bound"));
    }
}
