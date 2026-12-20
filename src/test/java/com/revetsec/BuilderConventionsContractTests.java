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

package com.revetsec;

import org.jspecify.annotations.NonNull;

import com.revetsec.ContractSupport.SourceAnalysis;
import org.junit.jupiter.api.Test;

import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.TypeElement;
import javax.lang.model.element.VariableElement;
import javax.lang.model.type.TypeKind;
import javax.lang.model.util.ElementFilter;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/** Source-attributed builder/value conventions, including calibrated negative fixtures. */
final class BuilderConventionsContractTests {
	@Test
	void exportedBuildersAndValueAccessorsFollowApprovedConventions() throws IOException {
		assertEquals(List.of(), findViolations(ContractSupport.repositoryRoot().resolve("src/main/java")));
	}

	@Test
	void publishedStoreConformanceKitFollowsTheSameBoxingRules() throws IOException {
		String kitPackage = "com.revetsec.conformance.store";
		Path sources = ContractSupport.repositoryRoot().resolve("src/test/java").resolve(kitPackage.replace('.', '/'));
		assertEquals(List.of(), findKitViolations(sources, kitPackage));
	}

	@Test
	void publishedTestKitFollowsTheSameBoxingRules() throws IOException {
		Path sources = ContractSupport.repositoryRoot().resolve(ContractSupport.TEST_KIT_SOURCES);
		assertEquals(List.of(), findKitViolations(sources, ContractSupport.TEST_KIT_PACKAGE));
	}

	private static @NonNull List<@NonNull String> findKitViolations(@NonNull Path sources, @NonNull String kitPackage)
			throws IOException {
		return ContractSupport.analyzeKit(sources, analysis -> {
			var types = ContractSupport.exportedTypes(analysis, Set.of(kitPackage));
			assertFalse(types.isEmpty(), "No exported types were audited in " + kitPackage);
			return findViolations(analysis, types);
		});
	}

	@Test
	void rejectsMissingCrvOuterNonnullableAndPrimitivePublicApiDeclarations() throws IOException {
		List<String> violations = findViolations(ContractSupport.repositoryRoot()
				.resolve("src/test/resources/contract-fixtures/builder-conventions"));
		assertEquals(List.of(
				"com.revetsec.BuilderConventionsFixture#LIMIT: primitive public field",
				"com.revetsec.BuilderConventionsFixture#count(): primitive value return",
				"com.revetsec.BuilderConventionsFixture#isReady(): primitive value return",
				"com.revetsec.BuilderConventionsFixture#select(int,java.lang.String): primitive public parameter index",
				"com.revetsec.BuilderConventionsFixture#withValue(java.lang.String): with factory must return a builder",
				"com.revetsec.BuilderConventionsFixture$Builder: missing CheckReturnValue",
				"com.revetsec.BuilderConventionsFixture$Builder#attempts(int): property argument must be nullable and boxed",
				"com.revetsec.BuilderConventionsFixture$Builder#put(java.lang.String): property argument must be nullable and boxed",
				"com.revetsec.BuilderConventionsFixture$Builder#range(java.lang.String,int): primitive public parameter limit",
				"com.revetsec.BuilderConventionsFixture$Builder#token(java.lang.String): property argument must be nullable and boxed",
				"com.revetsec.BuilderConventionsFixture$Builder#values(java.util.List): property argument must be nullable and boxed").stream().sorted().toList(), violations);
	}

	static @NonNull List<@NonNull String> findViolations(@NonNull Path sourceRoot) throws IOException {
		return ContractSupport.analyze(sourceRoot, analysis -> findViolations(analysis, ContractSupport.exportedTypes(analysis)));
	}

	private static @NonNull List<@NonNull String> findViolations(@NonNull SourceAnalysis analysis,
			@NonNull List<@NonNull TypeElement> exportedTypes) {
		List<String> violations = new ArrayList<>();
		for (TypeElement type : exportedTypes) {
			String name = analysis.getElements().getBinaryName(type).toString();
			boolean builder = type.getSimpleName().toString().endsWith("Builder");
			if (builder && type.getAnnotationMirrors().stream().noneMatch(annotation ->
					annotation.getAnnotationType().toString().equals("com.google.errorprone.annotations.CheckReturnValue")))
				violations.add(name + ": missing CheckReturnValue");
			for (VariableElement field : ElementFilter.fieldsIn(type.getEnclosedElements())) {
				if (ContractSupport.isPublicOrProtected(field) && analysis.isSourceAuthored(field)
						&& field.asType().getKind().isPrimitive())
					violations.add(name + "#" + field.getSimpleName() + ": primitive public field");
			}
			List<ExecutableElement> executables = new ArrayList<>();
			executables.addAll(ElementFilter.constructorsIn(type.getEnclosedElements()));
			executables.addAll(ElementFilter.methodsIn(analysis.getElements().getAllMembers(type)));
			for (ExecutableElement method : executables) {
				if (!ContractSupport.isPublicOrProtected(method) || !analysis.isSourceAuthored(method)) continue;
				String description = name + "#" + analysis.describe(method);
				String methodName = method.getSimpleName().toString();
				if (method.getModifiers().contains(Modifier.STATIC)
						&& (methodName.equals("with") || (methodName.startsWith("with")
								&& methodName.length() > 4 && Character.isUpperCase(methodName.charAt(4))))
						&& !(analysis.getTypes().asElement(method.getReturnType()) instanceof TypeElement returnedType
								&& returnedType.getSimpleName().toString().endsWith("Builder")))
					violations.add(description + ": with factory must return a builder");
				boolean propertyMethod = builder && method.getParameters().size() == 1
						&& analysis.getTypes().isSameType(analysis.getTypes().erasure(method.getReturnType()),
								analysis.getTypes().erasure(type.asType()))
						&& !(name.equals("com.revetsec.json.JsonObject$Builder")
								&& method.getSimpleName().contentEquals("putNull"))
						&& !(name.equals("com.revetsec.jose.JwtClaimsSet$Builder")
								&& method.getSimpleName().contentEquals("claimNull"));
				if (propertyMethod) {
					var parameter = method.getParameters().get(0).asType();
					boolean nullable = parameter.getAnnotationMirrors().stream().anyMatch(annotation ->
							annotation.getAnnotationType().toString().equals("org.jspecify.annotations.Nullable"));
					if (parameter.getKind().isPrimitive() || !nullable)
						violations.add(description + ": property argument must be nullable and boxed");
				}
				if (!propertyMethod)
					for (VariableElement parameter : method.getParameters())
						if (parameter.asType().getKind().isPrimitive())
							violations.add(description + ": primitive public parameter " + parameter.getSimpleName());
				if (method.getReturnType().getKind().isPrimitive()
						&& method.getReturnType().getKind() != TypeKind.VOID && !objectPrimitiveOverride(method, analysis))
					violations.add(description + ": primitive value return");
			}
		}
		violations.sort(null);
		return List.copyOf(violations);
	}

	private static boolean objectPrimitiveOverride(@NonNull ExecutableElement method, @NonNull SourceAnalysis analysis) {
		return (method.getSimpleName().contentEquals("hashCode") && method.getParameters().isEmpty())
				|| (method.getSimpleName().contentEquals("equals") && method.getParameters().size() == 1
				&& analysis.getTypes().isSameType(analysis.getTypes().erasure(method.getParameters().get(0).asType()),
						analysis.getElements().getTypeElement("java.lang.Object").asType()));
	}
}
