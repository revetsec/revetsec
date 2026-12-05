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
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.TestJwk;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;

import java.io.IOException;
import java.lang.reflect.Executable;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Type;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

import static java.util.Objects.requireNonNull;

/**
 * The OAuth issuer keeps its fixed RS256 profile (design §1.2 and §4.7). {@link OAuthIssuerSigningKey} has one
 * factory, for an RSA key pair, which refuses ML-DSA key pairs on every Java runtime, and no exported type of this
 * package takes a {@link JwsSigner}, so issuance has no public entry for an ML-DSA signer.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class OAuthIssuerSigningKeyMlDsaTests {
	private static final @NonNull String REFUSAL = "The RSA signing key or algorithm is invalid.";

	// §1.2: an ML-DSA key pair is refused by the RS256 factory with the RSA signer's fixed message, whether its keys are
	// foreign, Bouncy Castle's or, where the runtime provides ML-DSA, the runtime's own.
	@Test
	void mlDsaKeyPairsAreRefused(@NonNull TestReporter reporter) throws GeneralSecurityException {
		boolean provided = MlDsaRuntime.publish(reporter);
		Provider bouncyCastle = new BouncyCastleProvider();

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			byte[] raw = MlDsaTestKeys.publicKey(set, MlDsaTestKeys.seed(0x7a + MlDsaTestKeys.number(set)));
			List<KeyPair> pairs = new ArrayList<>(List.of(new KeyPair(MlDsaTestKeys.encodedKey(set, raw),
					new OpaqueKey()), KeyPairGenerator.getInstance(set.getStandardName(), bouncyCastle).generateKeyPair()));

			if (provided)
				pairs.add(KeyPairGenerator.getInstance(set.getStandardName()).generateKeyPair());

			for (KeyPair pair : pairs) {
				IllegalArgumentException failure = Assertions.assertThrows(IllegalArgumentException.class,
						() -> OAuthIssuerSigningKey.fromRsaKeyPair("issuer-key", pair.getPrivate(), pair.getPublic()));
				Assertions.assertEquals(REFUSAL, failure.getMessage(), set.getStandardName());
				Assertions.assertNull(failure.getCause());
			}
		}
	}

	// The profile is unchanged: an RSA key pair gives an RS256 signer, and the only public factory is the RSA one.
	@Test
	void theIssuerKeyStaysRs256Only() {
		TestJwk.Fixture rsa = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
		OAuthIssuerSigningKey key = OAuthIssuerSigningKey.fromRsaKeyPair("issuer-key", rsa.getPrivateKey(),
				rsa.getPublicKey());

		Assertions.assertEquals(JwsAlgorithm.RS256, key.signer().getAlgorithm());
		Assertions.assertEquals("issuer-key", key.getKeyId());
		Assertions.assertEquals(List.of("fromRsaKeyPair"), Arrays.stream(OAuthIssuerSigningKey.class.getDeclaredMethods())
				.filter(method -> Modifier.isPublic(method.getModifiers()) && Modifier.isStatic(method.getModifiers()))
				.map(Method::getName).sorted().toList());
	}

	// §1.2: "Issuance has no public entry for a JwsSigner." No public or protected constructor or method of an exported
	// type in this package declares a parameter that names JwsSigner, so no ML-DSA signer can reach the issuer.
	@Test
	void noExportedIssuerTypeTakesASigner() throws IOException, URISyntaxException, ClassNotFoundException {
		Path classes = Path.of(requireNonNull(OAuthIssuerSigningKey.class.getProtectionDomain().getCodeSource())
				.getLocation().toURI());
		Path directory = classes.resolve(OAuthIssuerSigningKey.class.getPackageName().replace('.', '/'));
		Assertions.assertTrue(Files.isDirectory(directory), () -> "compiled classes at " + directory);
		List<String> names;

		try (Stream<Path> files = Files.list(directory)) {
			names = files.map(file -> file.getFileName().toString()).filter(name -> name.endsWith(".class")
					&& !name.equals("package-info.class")).sorted().toList();
		}

		Assertions.assertTrue(names.contains("OAuthIssuerSigningKey.class"), names::toString);
		List<String> entries = new ArrayList<>();

		for (String name : names) {
			Class<?> type = Class.forName(OAuthIssuerSigningKey.class.getPackageName() + "." + name.substring(0,
					name.length() - ".class".length()), false, OAuthIssuerSigningKey.class.getClassLoader());

			if (!isExported(type))
				continue;

			List<Executable> executables = new ArrayList<>(Arrays.asList(type.getDeclaredConstructors()));
			executables.addAll(Arrays.asList(type.getDeclaredMethods()));

			for (Executable executable : executables)
				if ((Modifier.isPublic(executable.getModifiers()) || Modifier.isProtected(executable.getModifiers()))
						&& namesSigner(executable))
					entries.add(type.getName() + "#" + executable.getName());
		}

		Assertions.assertEquals(List.of(), entries);
	}

	/**
	 * Whether {@code type} and every type enclosing it are public.
	 */
	private static boolean isExported(@NonNull Class<?> type) {
		Class<?> enclosing = type.getEnclosingClass();
		return Modifier.isPublic(type.getModifiers()) && !type.isAnonymousClass() && !type.isLocalClass()
				&& (enclosing == null || isExported(enclosing));
	}

	/**
	 * Whether a parameter of {@code executable}, or a type argument within one, names {@link JwsSigner}.
	 */
	private static boolean namesSigner(@NonNull Executable executable) {
		for (Type parameter : executable.getGenericParameterTypes())
			if (parameter.getTypeName().contains(JwsSigner.class.getName()))
				return true;

		return false;
	}

	/**
	 * An opaque private key that reports {@code ML-DSA} and no encoding.
	 */
	@SuppressWarnings("serial")
	private static final class OpaqueKey implements PrivateKey {
		@Override
		public @NonNull String getAlgorithm() {
			return MlDsaTestKeys.FAMILY_NAME;
		}

		@Override
		public @Nullable String getFormat() {
			return null;
		}

		@Override
		public byte @Nullable [] getEncoded() {
			return null;
		}
	}
}
