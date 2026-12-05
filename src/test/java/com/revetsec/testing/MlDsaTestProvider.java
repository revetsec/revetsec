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

package com.revetsec.testing;

import com.revetsec.internal.crypto.MlDsaParameterSet;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.ThreadSafe;
import java.security.Key;
import java.security.KeyFactorySpi;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.security.spec.X509EncodedKeySpec;

import static java.util.Objects.requireNonNull;

/**
 * A test-only JCA provider whose ML-DSA {@code KeyFactory} services misbehave in one chosen way, so main code's
 * re-encoding refusals run on every Java runtime, with or without ML-DSA. Its name starts with
 * {@link MlDsaRuntime#TEST_PROVIDER_PREFIX}, so it never counts as the runtime's own ML-DSA.
 * <p>
 * {@link #installFirst(Behavior)} puts it at the head of the provider list, so a provider-less
 * {@code KeyFactory.getInstance} finds it first. A provider-less {@code KeyFactory} falls over to the next provider
 * when one throws, so only the behaviors that return a key decide the outcome whatever the runtime provides; a
 * refusal decides it only where no later provider offers the parameter set. Tests that install it must be serialized
 * with {@code @ResourceLock("java.security.Security")}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
@SuppressWarnings("serial")
public final class MlDsaTestProvider extends Provider {
	/**
	 * The provider's name.
	 */
	public static final @NonNull String NAME = MlDsaRuntime.TEST_PROVIDER_PREFIX + "MlDsaKeyFactory";

	/**
	 * What the {@code KeyFactory} does with an {@link X509EncodedKeySpec}.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 */
	@Immutable
	public enum Behavior {
		/**
		 * Returns a key that reports format {@code X.509} and exactly the given encoding.
		 */
		EXACT,
		/**
		 * Returns a key whose encoding differs from the given one in its last byte.
		 */
		OTHER_ENCODING,
		/**
		 * Returns a key whose format is {@code null}.
		 */
		NULL_FORMAT,
		/**
		 * Returns a key whose {@code getEncoded()} throws.
		 */
		THROWING_ENCODING,
		/**
		 * Returns {@code null}.
		 */
		NULL_KEY,
		/**
		 * Throws {@link InvalidKeySpecException}.
		 */
		REFUSING,
		/**
		 * Throws {@link IllegalStateException}.
		 */
		RUNTIME_FAILURE
	}

	private MlDsaTestProvider(@NonNull Behavior behavior) {
		super(NAME, "1.0", "Revetsec test ML-DSA KeyFactory: " + behavior);

		for (MlDsaParameterSet set : MlDsaParameterSet.values())
			putService(new KeyFactoryService(this, set.getStandardName(), behavior));
	}

	/**
	 * Installs a provider with {@code behavior} at the head of the provider list.
	 *
	 * @param behavior what its {@code KeyFactory} services do
	 * @return the handle, which removes the provider again
	 */
	public static @NonNull Installation installFirst(@NonNull Behavior behavior) {
		requireNonNull(behavior);

		if (Security.getProvider(NAME) != null)
			throw new IllegalStateException(NAME + " is already installed.");

		Security.insertProviderAt(new MlDsaTestProvider(behavior), 1);
		return new Installation();
	}

	/**
	 * Removes the provider on close.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 */
	@ThreadSafe
	public static final class Installation implements AutoCloseable {
		private Installation() {
			// Made only by installFirst.
		}

		@Override
		public void close() {
			Security.removeProvider(NAME);
		}
	}

	/**
	 * A {@code KeyFactory} service whose instances carry the behavior.
	 */
	@ThreadSafe
	private static final class KeyFactoryService extends Provider.Service {
		private final @NonNull Behavior behavior;

		private KeyFactoryService(@NonNull Provider provider,
															@NonNull String standardName,
															@NonNull Behavior behavior) {
			super(provider, "KeyFactory", standardName, LenientKeyFactory.class.getName(), null, null);
			this.behavior = behavior;
		}

		@Override
		public @NonNull Object newInstance(@Nullable Object constructorParameter) {
			return new LenientKeyFactory(this.behavior);
		}
	}

	/**
	 * The {@code KeyFactory} engine.
	 */
	@ThreadSafe
	private static final class LenientKeyFactory extends KeyFactorySpi {
		private final @NonNull Behavior behavior;

		private LenientKeyFactory(@NonNull Behavior behavior) {
			this.behavior = behavior;
		}

		@Override
		protected @Nullable PublicKey engineGeneratePublic(@Nullable KeySpec keySpec) throws InvalidKeySpecException {
			if (!(keySpec instanceof X509EncodedKeySpec x509))
				throw new InvalidKeySpecException("Only X.509 encodings.");

			byte[] encoded = x509.getEncoded();

			return switch (this.behavior) {
				case EXACT -> MlDsaTestKeys.foreignKey(MlDsaTestKeys.FAMILY_NAME, "X.509", encoded);
				case OTHER_ENCODING -> {
					encoded[encoded.length - 1] ^= 1;
					yield MlDsaTestKeys.foreignKey(MlDsaTestKeys.FAMILY_NAME, "X.509", encoded);
				}
				case NULL_FORMAT -> MlDsaTestKeys.foreignKey(MlDsaTestKeys.FAMILY_NAME, null, encoded);
				case THROWING_ENCODING -> new ThrowingKey();
				case NULL_KEY -> null;
				case REFUSING -> throw new InvalidKeySpecException("Refused by the test provider.");
				case RUNTIME_FAILURE -> throw new IllegalStateException("Failed in the test provider.");
			};
		}

		@Override
		protected @NonNull PrivateKey engineGeneratePrivate(@Nullable KeySpec keySpec) throws InvalidKeySpecException {
			throw new InvalidKeySpecException("Public keys only.");
		}

		@Override
		protected <T extends KeySpec> @NonNull T engineGetKeySpec(@Nullable Key key,
																															@Nullable Class<@NonNull T> keySpec) throws InvalidKeySpecException {
			throw new InvalidKeySpecException("Not supported.");
		}

		@Override
		protected @NonNull Key engineTranslateKey(@Nullable Key key) {
			throw new UnsupportedOperationException("Not supported.");
		}
	}

	/**
	 * A key that reports {@code ML-DSA} and {@code X.509} but cannot give its encoding.
	 */
	@ThreadSafe
	private static final class ThrowingKey implements PublicKey {
		private static final long serialVersionUID = 1L;

		@Override
		public @NonNull String getAlgorithm() {
			return MlDsaTestKeys.FAMILY_NAME;
		}

		@Override
		public @NonNull String getFormat() {
			return "X.509";
		}

		@Override
		public byte @NonNull [] getEncoded() {
			throw new IllegalStateException("No encoding.");
		}
	}
}
