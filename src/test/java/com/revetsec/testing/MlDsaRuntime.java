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
import org.junit.jupiter.api.TestReporter;

import javax.annotation.concurrent.ThreadSafe;
import java.security.Provider;
import java.security.Security;

import static java.util.Objects.requireNonNull;

/**
 * Which branch an ML-DSA test takes on this Java runtime: "provided" when the runtime's own JCA providers offer the
 * service, "absent" otherwise. No test is skipped either way; each branch asserts its own outcome.
 * <p>
 * The lookups ask every installed provider for the service by name, as main code's {@code getInstance} calls without
 * a provider argument do. A service offered only by Bouncy Castle or by a {@code RevetsecTest} provider that a
 * serialized test installed does not count, so a test that installs one cannot change the answer. On Java 24 and
 * later ML-DSA must be provided, and on Java 25 and later {@code SHAKE256-512} too: a capable runtime without them
 * fails here instead of quietly taking the absent branch.
 * <p>
 * Every branching test publishes its branch as a report entry through {@link #publish(TestReporter)}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
public final class MlDsaRuntime {
	/**
	 * The report entry that names the ML-DSA branch: {@code provided} or {@code absent}.
	 */
	public static final @NonNull String ML_DSA_ENTRY = "ml-dsa-runtime";

	/**
	 * The report entry that names the {@code SHAKE256-512} branch: {@code provided} or {@code absent}.
	 */
	public static final @NonNull String SHAKE256_ENTRY = "shake256-512-runtime";

	/**
	 * The name prefix of every test-only JCA provider, which never counts as the runtime's own.
	 */
	public static final @NonNull String TEST_PROVIDER_PREFIX = "RevetsecTest";

	private static final @NonNull String BOUNCY_CASTLE = "BC";
	private static final int FIRST_ML_DSA_FEATURE = 24;
	private static final int FIRST_SHAKE256_512_FEATURE = 25;

	private MlDsaRuntime() {
		// Static helpers only.
	}

	/**
	 * Returns whether the runtime's own providers offer a {@code KeyFactory} and a {@code Signature} for {@code set}.
	 *
	 * @param set the parameter set
	 * @return {@code true} on the provided branch
	 * @throws AssertionError on Java 24 or later if they are missing
	 */
	public static boolean provides(@NonNull MlDsaParameterSet set) {
		requireNonNull(set);
		boolean provided = isOwnService("KeyFactory", set.getStandardName())
				&& isOwnService("Signature", set.getStandardName());

		if (!provided && Runtime.version().feature() >= FIRST_ML_DSA_FEATURE)
			throw new AssertionError("Java " + Runtime.version() + " must provide " + set.getStandardName() + ".");

		return provided;
	}

	/**
	 * Returns whether the runtime's own providers offer every ML-DSA parameter set. Runtimes provide all three or none;
	 * a runtime that provides only some fails here, so no test silently takes a mixed branch.
	 *
	 * @return {@code true} on the provided branch
	 * @throws AssertionError if only some are provided, or none on Java 24 or later
	 */
	public static boolean providesAll() {
		int provided = 0;

		for (MlDsaParameterSet set : MlDsaParameterSet.values())
			if (provides(set))
				++provided;

		if (provided != 0 && provided != MlDsaParameterSet.values().length)
			throw new AssertionError("Java " + Runtime.version() + " provides only some ML-DSA parameter sets.");

		return provided != 0;
	}

	/**
	 * Returns whether the runtime's own providers offer the {@code SHAKE256-512} digest.
	 *
	 * @return {@code true} on the provided branch
	 * @throws AssertionError on Java 25 or later if it is missing
	 */
	public static boolean providesShake256() {
		boolean provided = isOwnService("MessageDigest", "SHAKE256-512");

		if (!provided && Runtime.version().feature() >= FIRST_SHAKE256_512_FEATURE)
			throw new AssertionError("Java " + Runtime.version() + " must provide SHAKE256-512.");

		return provided;
	}

	/**
	 * Records both branches in the test report.
	 *
	 * @param reporter the test's reporter
	 * @return {@link #providesAll()}
	 */
	public static boolean publish(@NonNull TestReporter reporter) {
		requireNonNull(reporter);
		boolean provided = providesAll();
		reporter.publishEntry(ML_DSA_ENTRY, provided ? "provided" : "absent");
		reporter.publishEntry(SHAKE256_ENTRY, providesShake256() ? "provided" : "absent");
		return provided;
	}

	private static boolean isOwnService(@NonNull String type,
																			@NonNull String name) {
		for (Provider provider : Security.getProviders())
			if (!provider.getName().equals(BOUNCY_CASTLE) && !provider.getName().startsWith(TEST_PROVIDER_PREFIX)
					&& provider.getService(type, name) != null)
				return true;

		return false;
	}
}
