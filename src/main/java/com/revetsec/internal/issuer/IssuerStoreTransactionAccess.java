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

package com.revetsec.internal.issuer;

import com.revetsec.StoreAdmission;
import com.revetsec.StoreTemporalCondition;
import com.revetsec.oauth.server.OAuthStoreEntry;
import com.revetsec.oauth.server.OAuthStoreKey;
import com.revetsec.oauth.server.OAuthStoreTransaction;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.lang.invoke.MethodHandles;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static java.util.Objects.requireNonNull;

/** Internal access to the engine's checked transaction factories for the version-matched store test kit. */
public final class IssuerStoreTransactionAccess {
    private static final @NonNull AtomicReference<@Nullable Operations> REGISTERED = new AtomicReference<>();

    private IssuerStoreTransactionAccess() {}

    /** Uses the same factory checks as transactions created during issuer operations. */
    public interface Operations {
        OAuthStoreTransaction.@NonNull Condition condition(@NonNull OAuthStoreKey key, @Nullable String version);
        OAuthStoreTransaction.@NonNull Mutation put(@NonNull OAuthStoreEntry entry);
        OAuthStoreTransaction.@NonNull Mutation remove(@NonNull OAuthStoreKey key);
        @NonNull OAuthStoreTransaction transaction(OAuthStoreTransaction.@NonNull Purpose purpose,
                @NonNull StoreAdmission admission, @Nullable StoreTemporalCondition time,
                @NonNull List<OAuthStoreTransaction.@NonNull Condition> conditions,
                @NonNull List<OAuthStoreTransaction.@NonNull Mutation> mutations);
    }

    /** Installs the implementation owned by the transaction class. */
    public static void install(@NonNull Operations operations) {
        if (operations.getClass().getNestHost() != OAuthStoreTransaction.class)
            throw new IllegalArgumentException("Only the issuer transaction can install its operations.");
        if (!REGISTERED.compareAndSet(null, operations))
            throw new IllegalStateException("Issuer transaction operations are already installed.");
    }

    /** Returns the checked factories after their owner has initialized. */
    public static @NonNull Operations get() {
        try {
            MethodHandles.lookup().ensureInitialized(OAuthStoreTransaction.class);
        } catch (IllegalAccessException impossible) {
            throw new AssertionError(impossible);
        }
        return requireNonNull(REGISTERED.get());
    }
}
