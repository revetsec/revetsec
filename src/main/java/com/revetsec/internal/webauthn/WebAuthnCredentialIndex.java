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

import com.revetsec.webauthn.WebAuthnStoreKey;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.Immutable;
import java.nio.ByteBuffer;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static java.util.Objects.requireNonNull;

/**
 * Bounded account credential index for enrollment exclusion, second-factor requests and listing. This lists active
 * IDs with their transport hints;
 * removal must leave a revoked credential tombstone at the credential key so an ID is never
 * reassigned. Index changes, credential changes and account fence predicates share one commit.
 */
@Immutable
final class WebAuthnCredentialIndex {
    static final int MAXIMUM_CREDENTIALS = 64;
    static final int VERSION = 2;
    /** Bytes before each credential ID: its length and its transports. */
    static final int ENTRY_HEADER_BYTES = 3;
    static final int MAXIMUM_PAYLOAD_BYTES = 3 + 64 + MAXIMUM_CREDENTIALS * (ENTRY_HEADER_BYTES + 1_023);
    private static final @NonNull Instant PERMANENT = Instant.ofEpochSecond(Instant.MAX.getEpochSecond());

    private final @NonNull String namespace;
    private final @NonNull String relyingPartyId;
    private final @NonNull WebAuthnRecordCodec records;

    WebAuthnCredentialIndex(@NonNull String namespace, @NonNull String relyingPartyId,
            @NonNull WebAuthnRecordCodec records) {
        WebAuthnStoreKey.forAccountCredentialIndex(requireNonNull(namespace),
                requireNonNull(relyingPartyId), new byte[] {1});
        this.namespace = namespace;
        this.relyingPartyId = relyingPartyId;
        this.records = requireNonNull(records);
    }

    @NonNull State empty(byte @NonNull [] userHandle) {
        return new State(userHandle, List.of());
    }

    @NonNull Encoded encode(@NonNull State state, @NonNull Instant floor) {
        requireNonNull(state);
        byte[] handle = state.userHandle();
        WebAuthnStoreKey key = WebAuthnStoreKey.forAccountCredentialIndex(
                this.namespace, this.relyingPartyId, handle);
        List<Entry> entries = state.entries();
        int length = 3 + handle.length;
        for (Entry entry : entries) length += ENTRY_HEADER_BYTES + entry.credentialId.length;
        byte[] payload = new byte[length];
        try {
            ByteBuffer writer = ByteBuffer.wrap(payload);
            writer.put((byte) VERSION).put((byte) handle.length).put((byte) entries.size()).put(handle);
            for (Entry entry : entries) writer.putShort((short) entry.credentialId.length)
                    .put((byte) entry.transports).put(entry.credentialId);
            return new Encoded(key, this.records.sealEntity(key, payload, PERMANENT, floor));
        } finally {
            Arrays.fill(handle, (byte) 0);
            Arrays.fill(payload, (byte) 0);
        }
    }

    @NonNull State decode(@NonNull WebAuthnStoreKey key, byte @NonNull [] sealedBytes,
            @NonNull Clock clock) throws WebAuthnRecordException {
        requireNonNull(key);
        requireNonNull(sealedBytes);
        requireNonNull(clock);
        if (key.getKind() != WebAuthnStoreKey.Kind.ACCOUNT_CREDENTIAL_INDEX)
            throw new WebAuthnRecordException();
        byte[] payload = this.records.openAdmitted(key, sealedBytes, clock);
        try {
            if (payload.length < 4 || payload.length > MAXIMUM_PAYLOAD_BYTES || payload[0] != VERSION)
                throw new WebAuthnRecordException();
            ByteBuffer reader = ByteBuffer.wrap(payload);
            reader.get();
            int handleLength = reader.get() & 0xff;
            int count = reader.get() & 0xff;
            if (handleLength < 1 || handleLength > 64 || count > MAXIMUM_CREDENTIALS
                    || reader.remaining() < handleLength + count * (ENTRY_HEADER_BYTES + 1))
                throw new WebAuthnRecordException();
            byte[] handle = new byte[handleLength];
            reader.get(handle);
            List<Entry> entries = new ArrayList<>(count);
            try {
                byte[] previous = null;
                for (int index = 0; index < count; index++) {
                    if (reader.remaining() < ENTRY_HEADER_BYTES) throw new WebAuthnRecordException();
                    int idLength = Short.toUnsignedInt(reader.getShort());
                    int transports = reader.get() & 0xff;
                    if (!WebAuthnTransports.isValid(transports) || idLength < 1 || idLength > 1_023 || reader.remaining() < idLength)
                        throw new WebAuthnRecordException();
                    byte[] id = new byte[idLength];
                    reader.get(id);
                    if (previous != null && Arrays.compareUnsigned(previous, id) >= 0)
                        throw new WebAuthnRecordException();
                    entries.add(new Entry(id, transports));
                    previous = id;
                }
                if (reader.hasRemaining() || !key.equals(WebAuthnStoreKey.forAccountCredentialIndex(
                        this.namespace, this.relyingPartyId, handle)))
                    throw new WebAuthnRecordException();
                return new State(handle, entries);
            } finally {
                Arrays.fill(handle, (byte) 0);
            }
        } catch (IllegalArgumentException failure) {
            throw new WebAuthnRecordException();
        } finally { Arrays.fill(payload, (byte) 0); }
    }

    /** One credential of the account. Transports are a hint for the browser, see {@link WebAuthnTransports}. */
    @Immutable
    static final class Entry {
        private final byte @NonNull [] credentialId;
        private final int transports;

        Entry(byte @NonNull [] credentialId, int transports) {
            if (credentialId.length < 1 || credentialId.length > 1_023 || !WebAuthnTransports.isValid(transports))
                throw new IllegalArgumentException("Invalid WebAuthn credential index");
            this.credentialId = credentialId.clone();
            this.transports = transports;
        }

        byte @NonNull [] credentialId() { return this.credentialId.clone(); }
        int transports() { return this.transports; }
        @Override public @NonNull String toString() { return "Entry{id=<redacted>}"; }
    }

    @Immutable
    static final class State {
        private final byte @NonNull [] userHandle;
        private final @NonNull List<@NonNull Entry> entries;

        State(byte @NonNull [] userHandle, @NonNull List<@NonNull Entry> entries) {
            requireNonNull(userHandle);
            if (userHandle.length < 1 || userHandle.length > 64 || entries.size() > MAXIMUM_CREDENTIALS)
                throw new IllegalArgumentException("Invalid WebAuthn credential index");
            for (int index = 1; index < entries.size(); index++)
                if (Arrays.compareUnsigned(entries.get(index - 1).credentialId, entries.get(index).credentialId) >= 0)
                    throw new IllegalArgumentException("Invalid WebAuthn credential index");
            this.userHandle = userHandle.clone();
            this.entries = List.copyOf(entries);
        }

        byte @NonNull [] userHandle() { return this.userHandle.clone(); }
        @NonNull List<@NonNull Entry> entries() { return this.entries; }
        @NonNull List<byte @NonNull []> credentialIds() {
            return this.entries.stream().map(Entry::credentialId).toList();
        }
        int size() { return this.entries.size(); }
        boolean contains(byte @NonNull [] id) {
            requireNonNull(id);
            return this.entries.stream().anyMatch(entry -> Arrays.equals(entry.credentialId, id));
        }
        @NonNull State withAdded(byte @NonNull [] id, int transports) {
            requireNonNull(id);
            if (this.entries.size() == MAXIMUM_CREDENTIALS || contains(id))
                throw new IllegalArgumentException("Cannot add credential ID");
            List<Entry> updated = new ArrayList<>(this.entries);
            updated.add(new Entry(id, transports));
            updated.sort((left, right) -> Arrays.compareUnsigned(left.credentialId, right.credentialId));
            return new State(this.userHandle, updated);
        }
        @NonNull State without(byte @NonNull [] id) {
            requireNonNull(id);
            if (!contains(id)) throw new IllegalArgumentException("Credential ID absent");
            return new State(this.userHandle, this.entries.stream()
                    .filter(entry -> !Arrays.equals(entry.credentialId, id)).toList());
        }
        @Override public @NonNull String toString() { return "CredentialIndex{ids=<redacted>}"; }
    }

    @Immutable
    static final class Encoded {
        private final @NonNull WebAuthnStoreKey key;
        private final byte @NonNull [] sealedBytes;
        private Encoded(@NonNull WebAuthnStoreKey key, byte @NonNull [] sealedBytes) {
            this.key = key;
            this.sealedBytes = sealedBytes.clone();
        }
        @NonNull WebAuthnStoreKey key() { return this.key; }
        byte @NonNull [] sealedBytes() { return this.sealedBytes.clone(); }
        @Override public @NonNull String toString() { return "Encoded{index=<redacted>, no proof}"; }
    }
}
