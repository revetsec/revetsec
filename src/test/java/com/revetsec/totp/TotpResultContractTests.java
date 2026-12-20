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

package com.revetsec.totp;

import org.junit.jupiter.api.Test;
import org.jspecify.annotations.NonNull;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Exact public shape of confirmed-but-unreleased outcomes, without proof construction. */
final class TotpResultContractTests {
	@Test void everyMutationFamilyHasOneRestrictedPayloadFreeReconciliationSingleton() throws ReflectiveOperationException {
		for(Class<?> family:List.of(TotpEnrollmentRequestResult.class,TotpEnrollmentResult.class,
				TotpVerificationResult.class,RecoveryCodeUseResult.class,RecoveryCodeRotationResult.class,
				TotpFactorRemovalResult.class,TotpEnrollmentCancellationResult.class,
				TotpNamespaceInitializationResult.class,TotpStoreResealResult.class,
				TotpFactorImportResult.class)) {
			Class<?> variant=List.of(family.getDeclaredClasses()).stream()
					.filter(type->type.getSimpleName().equals("ReconciliationRequired")).findFirst().orElseThrow();
			assertTrue(Modifier.isPublic(variant.getModifiers()));
			assertTrue(Modifier.isFinal(variant.getModifiers()));
			assertEquals(0,Arrays.stream(variant.getDeclaredFields()).filter(field->!field.isSynthetic()).count());
			assertEquals(0,Arrays.stream(variant.getDeclaredMethods()).filter(method->!method.isSynthetic()).count());
			assertEquals(0,variant.getConstructors().length);
			Constructor<?> constructor=variant.getDeclaredConstructors()[0];
			assertTrue(Modifier.isPrivate(constructor.getModifiers()));
			assertEquals(0,constructor.getParameterCount());
			Method factory=family.getDeclaredMethod("reconciliationRequired");
			assertTrue(Modifier.isStatic(factory.getModifiers()));
			assertFalse(Modifier.isPublic(factory.getModifiers()));
			assertFalse(Modifier.isProtected(factory.getModifiers()));
			Object first=factory.invoke(null),second=factory.invoke(null);
			assertSame(first,second);
			assertEquals(variant,first.getClass());
			assertEquals(family.getSimpleName()+"{<redacted>}",first.toString());
			assertTrue(Arrays.asList(family.getPermittedSubclasses()).contains(variant));
		}
	}

	@Test void pureStatusKeepsItsThreeSnapshotVariants() {
		assertEquals(Set.of("Present","Absent","Unavailable"),Arrays.stream(TotpStatusResult.class.getPermittedSubclasses()).map(Class::getSimpleName).collect(Collectors.toSet()));
		assertEquals(Set.of("getStatus"),publicDeclaredMethods(TotpStatusResult.Present.class));
		assertEquals(Set.of(),publicDeclaredMethods(TotpStatusResult.Absent.class));
		assertEquals(Set.of("getReason"),publicDeclaredMethods(TotpStatusResult.Unavailable.class));
	}
	private static @NonNull Set<@NonNull String> publicDeclaredMethods(@NonNull Class<?> type){return Arrays.stream(type.getDeclaredMethods())
		.filter(method->Modifier.isPublic(method.getModifiers())&&!method.isSynthetic()).map(Method::getName).collect(Collectors.toSet());}

	@Test void unavailableReasonsPreserveOldOrderAndAppendOnlySelectedReasons() {
		assertEquals(List.of("DEPENDENCY_UNAVAILABLE","ADMISSION_CLOSED","FENCED","CAPACITY_REFUSED",
				"INVALID_STORED_STATE","SEALING_KEY_UNAVAILABLE",
				"NAMESPACE_NOT_INITIALIZED","DEADLINE_EXCEEDED","CONFLICT_LIMIT_REACHED",
				"ATTEMPT_INCOMPLETE","TIME_AUTHORITY_UNAVAILABLE","CLOCK_HEALTH_UNCONFIRMED"),
				Arrays.stream(TotpUnavailableReason.values()).map(Enum::name).toList());
	}
}
