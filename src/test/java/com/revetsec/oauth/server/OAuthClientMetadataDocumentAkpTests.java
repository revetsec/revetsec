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

package com.revetsec.oauth.server;

import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.testing.MlDsaTestKeys;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

/**
 * A client ID metadata document's {@code jwks} keeps its 1.0.0 key types in 1.1.0: RSA, EC and OKP. A document with an
 * {@code AKP} (ML-DSA, RFC 9964) key is invalid, as any other key type is, whichever parameter set it names, also beside
 * an accepted key; the same document with an RSA key in its place is accepted.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class OAuthClientMetadataDocumentAkpTests {
	private static final String ID = "https://client.example.com/metadata";
	private static final OAuthClientMetadataAddressResolver RESOLVER = (host, budget) -> {
		throw new AssertionError("No resolution during parsing");
	};
	private static final String RSA_KEY = "{\"kty\":\"RSA\",\"n\":\"AQ\",\"e\":\"Aw\"}";
	private static final int DEFAULT_DOCUMENT_BYTES = 5_120;

	@Test
	void aDocumentWithAnAkpKeyStaysInvalid() {
		Assertions.assertEquals(ID, parse(document(List.of(RSA_KEY))).clientId());

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			String pub = Base64.getUrlEncoder().withoutPadding().encodeToString(MlDsaTestKeys.publicKey(set,
					MlDsaTestKeys.seed(MlDsaTestKeys.number(set) + 1)));
			String akp = "{\"kty\":\"AKP\",\"alg\":\"" + set.getStandardName() + "\",\"pub\":\"" + pub + "\"}";
			String withoutAlg = "{\"kty\":\"AKP\",\"pub\":\"" + pub + "\"}";

			for (List<String> keys : List.of(List.of(akp), List.of(withoutAlg), List.of(RSA_KEY, akp), List.of(akp,
					RSA_KEY))) {
				// Within the default 5,120-byte document cap, so only the key type refuses it.
				Assertions.assertTrue(document(keys).getBytes(StandardCharsets.UTF_8).length <= DEFAULT_DOCUMENT_BYTES);
				Assertions.assertThrows(OAuthServerAdmissionFailure.class, () -> parse(document(keys)), set + " " + keys.size());
			}
		}
	}

	private static @NonNull String document(@NonNull List<@NonNull String> keys) {
		return "{\"client_id\":\"" + ID + "\",\"client_name\":\"Display\",\"redirect_uris\":"
				+ "[\"https://client.example.com/callback\"],\"token_endpoint_auth_method\":\"none\",\"jwks\":{\"keys\":["
				+ String.join(",", keys) + "]}}";
	}

	private static @NonNull OAuthClientMetadataDocument parse(@NonNull String json) {
		return OAuthClientMetadataDocument.parse(ID, json.getBytes(StandardCharsets.UTF_8),
				OAuthClientMetadataPolicy.fromAddressResolverAndCache(RESOLVER,
						InMemoryOAuthClientMetadataCache.fromMaximumEntries(128)), OAuthServerIngressLimits.fromDefaults(),
				false, false);
	}
}
