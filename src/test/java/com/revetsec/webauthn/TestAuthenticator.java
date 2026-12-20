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

package com.revetsec.webauthn;

import com.revetsec.internal.encoding.Base64Url;
import com.revetsec.json.JsonString;
import com.revetsec.testing.TestCoseKeys;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Arrays;

/**
 * A software authenticator with one credential. It registers Ed25519 keys and signs assertions with any supported key.
 * Its responses can be changed before they are signed.
 */
final class TestAuthenticator {
	static final int USER_PRESENT = 0x01, RESERVED = 0x02, USER_VERIFIED = 0x04, BACKUP_ELIGIBLE = 0x08,
			BACKED_UP = 0x10, ATTESTED = 0x40, EXTENSIONS = 0x80;

	final @NonNull String relyingPartyId;
	final byte @NonNull [] credentialId;
	final @NonNull KeyPair pair;
	int counter;

	TestAuthenticator(@NonNull String relyingPartyId, byte @NonNull [] credentialId) {
		this(relyingPartyId, credentialId, TestCoseKeys.generate("Ed25519"));
	}

	TestAuthenticator(@NonNull String relyingPartyId, byte @NonNull [] credentialId, @NonNull KeyPair pair) {
		this.relyingPartyId = relyingPartyId;
		this.credentialId = credentialId;
		this.pair = pair;
	}

	@NonNull Response registration(@NonNull WebAuthnBrowserRequest request) {
		Response response = new Response(this, request, "webauthn.create");
		response.flags |= ATTESTED;
		return response;
	}

	@NonNull Response assertion(@NonNull WebAuthnBrowserRequest request, byte @Nullable [] handle) {
		Response response = new Response(this, request, "webauthn.get");
		response.handle = handle;
		return response;
	}

	/** Every field may be changed before the response is signed and rendered. */
	static final class Response {
		private final boolean registration;
		@NonNull String type;
		@NonNull String challenge;
		@NonNull String origin;
		@NonNull String clientExtra = "";
		@NonNull String results = "{}";
		@Nullable String rawId;
		@NonNull String format = "none";
		@NonNull String transports = "[\"usb\"]";
		@NonNull String relyingPartyId;
		int flags = USER_PRESENT | USER_VERIFIED;
		int counter;
		int coseAlgorithm = 0x27;
		/** Sent instead of the signer's own key. */
		byte @Nullable [] coseKey;
		byte @NonNull [] credentialId;
		byte @Nullable [] handle;
		byte @NonNull [] extensions = {};
		@NonNull KeyPair signer;

		private Response(@NonNull TestAuthenticator authenticator, @NonNull WebAuthnBrowserRequest request,
				@NonNull String type) {
			this.registration = type.equals("webauthn.create");
			this.type = type;
			this.relyingPartyId = authenticator.relyingPartyId;
			this.origin = "https://" + authenticator.relyingPartyId;
			this.challenge = ((JsonString) request.getPublicKeyOptions().find("challenge").orElseThrow()).getValue();
			this.credentialId = authenticator.credentialId;
			this.signer = authenticator.pair;
			this.counter = authenticator.counter;
		}

		/** Adds a signed extension output with one member. */
		void signedExtensions(@NonNull String name, int value) {
			ByteArrayOutputStream out = new ByteArrayOutputStream();
			out.write(0xa1);
			text(out, name);
			out.write(value);
			this.extensions = out.toByteArray();
			this.flags |= EXTENSIONS;
		}

		byte @NonNull [] json() {
			String id = Base64Url.encode(this.credentialId);
			byte[] client = bytes("{\"type\":\"" + this.type + "\",\"challenge\":\"" + this.challenge
					+ "\",\"origin\":\"" + this.origin + "\"" + this.clientExtra + "}");
			byte[] data = authenticatorData();
			return bytes("{\"id\":\"" + id + "\",\"rawId\":\"" + (this.rawId == null ? id : this.rawId)
					+ "\",\"type\":\"public-key\",\"response\":{\"clientDataJSON\":\"" + Base64Url.encode(client)
					+ "\",\"authenticatorData\":\"" + Base64Url.encode(data) + "\","
					+ (this.registration ? "\"attestationObject\":\"" + Base64Url.encode(attestation(data))
							+ "\",\"publicKeyAlgorithm\":-8,\"transports\":" + this.transports
							: "\"signature\":\"" + Base64Url.encode(sign(data, client)) + "\"" + (this.handle == null
									? "" : ",\"userHandle\":\"" + Base64Url.encode(this.handle) + "\""))
					+ "},\"clientExtensionResults\":" + this.results + "}");
		}

		private byte @NonNull [] authenticatorData() {
			ByteArrayOutputStream out = new ByteArrayOutputStream();
			out.writeBytes(hash(bytes(this.relyingPartyId)));
			out.write(this.flags);
			out.writeBytes(ByteBuffer.allocate(4).putInt(this.counter).array());
			if (this.registration) {
				out.writeBytes(new byte[16]);
				out.writeBytes(new byte[] {0, (byte) this.credentialId.length});
				out.writeBytes(this.credentialId);
				out.writeBytes(this.coseKey == null ? publicKey() : this.coseKey);
			}
			out.writeBytes(this.extensions);
			return out.toByteArray();
		}

		private byte @NonNull [] publicKey() {
			ByteArrayOutputStream out = new ByteArrayOutputStream();
			out.writeBytes(new byte[] {(byte) 0xa4, 1, 1, 3, (byte) this.coseAlgorithm});
			if (this.coseAlgorithm == 0x38) out.write(34);
			out.writeBytes(new byte[] {0x20, 6, 0x21, 0x58, 32});
			byte[] spki = this.signer.getPublic().getEncoded();
			out.writeBytes(Arrays.copyOfRange(spki, spki.length - 32, spki.length));
			return out.toByteArray();
		}

		private byte @NonNull [] attestation(byte @NonNull [] data) {
			ByteArrayOutputStream out = new ByteArrayOutputStream();
			out.write(0xa3);
			text(out, "fmt");
			text(out, this.format);
			text(out, "authData");
			out.writeBytes(new byte[] {0x58, (byte) data.length});
			out.writeBytes(data);
			text(out, "attStmt");
			out.write(0xa0);
			return out.toByteArray();
		}

		private byte @NonNull [] sign(byte @NonNull [] data, byte @NonNull [] client) {
			try {
				Signature signature = Signature.getInstance(switch (this.signer.getPrivate().getAlgorithm()) {
					case "EC" -> "SHA256withECDSA";
					case "RSA" -> "SHA256withRSA";
					default -> "Ed25519";
				});
				signature.initSign(this.signer.getPrivate());
				signature.update(data);
				signature.update(hash(client));
				return signature.sign();
			} catch (GeneralSecurityException failure) {
				throw new IllegalStateException(failure);
			}
		}

		/** Strings under 24 bytes have a one-byte CBOR header. */
		private static void text(@NonNull ByteArrayOutputStream out, @NonNull String value) {
			out.write(0x60 | value.length());
			out.writeBytes(bytes(value));
		}
	}

	private static byte @NonNull [] bytes(@NonNull String text) {
		return text.getBytes(StandardCharsets.UTF_8);
	}

	private static byte @NonNull [] hash(byte @NonNull [] input) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(input);
		} catch (GeneralSecurityException failure) {
			throw new IllegalStateException(failure);
		}
	}
}
