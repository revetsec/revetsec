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
import com.sun.source.tree.AnnotationTree;
import com.sun.source.tree.BinaryTree;
import com.sun.source.tree.CaseTree;
import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.ConditionalExpressionTree;
import com.sun.source.tree.ExpressionTree;
import com.sun.source.tree.IdentifierTree;
import com.sun.source.tree.LiteralTree;
import com.sun.source.tree.MemberReferenceTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.NewArrayTree;
import com.sun.source.tree.NewClassTree;
import com.sun.source.tree.ParenthesizedTree;
import com.sun.source.tree.SwitchExpressionTree;
import com.sun.source.tree.SynchronizedTree;
import com.sun.source.tree.Tree;
import com.sun.source.tree.TypeCastTree;
import com.sun.source.tree.VariableTree;
import com.sun.source.tree.YieldTree;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.ModuleElement;
import javax.lang.model.element.NestingKind;
import javax.lang.model.element.TypeElement;
import javax.lang.model.element.VariableElement;
import javax.lang.model.type.DeclaredType;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.util.ElementFilter;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Source-level policy guards for properties functional tests cannot see (plan 12.3 M0, R4, R10, R18, 14.6, M1's
 * G6-4, G6-10 and G7-7, and M2's G8-3, G8-4 and M2-10; Pyranid precedent). Two mechanisms check {@code src/main/java}:
 * <ul>
 *   <li>regular expressions, each rule a list of alternatives, matched over each whole file after Unicode escapes
 *   are translated and comments and string literals removed, so only live code counts and a construct split
 *   across lines still matches;</li>
 *   <li>javac-attributed checks for what text cannot see reliably: {@code synchronized} however it is spelled,
 *   banned methods and constructors reached through calls, method references, {@code new} or {@code super(...)},
 *   however the call is qualified (see {@link #MEMBER_BANS}), classes that extend or implement a banned
 *   supertype ({@link #SUPERTYPE_BANS}), mutable static fields ({@code mutable-static}, below), the four M2
 *   checks below, and the string constants of {@code ml-dsa-engine-name} (1.1.0, below).</li>
 * </ul>
 * Most rules apply to every file. The scoped ones:
 * <ul>
 *   <li>{@code constant-time-comparison} applies where secrets and key material are handled: {@code internal.crypto},
 *   which holds the sealer's keys and sealed state, HMAC tags and the signature and public-key helpers that JOSE and
 *   SAML share, {@code StateSealer.java}, {@code SealingKey.java}, and OAuth's
 *   {@code PendingAuthorizationResolver.java}, which checks state and the browser-binding digest;</li>
 *   <li>{@code byte-comparison} applies to {@code internal.jose} and {@code oauth}, where most string comparisons
 *   are of public identifiers, so only byte comparisons are confined to {@code ConstantTime};</li>
 *   <li>{@code ascii-case-fold} applies to {@code scim}, {@code internal.json} and {@code internal.jose} (the
 *   {@code typ} media type, M2-4);</li>
 *   <li>{@code jca-provider-argument} applies to {@code internal.jose}, {@code internal.crypto} and the public {@code JwsSigner};</li>
 *   <li>{@code raw-base64url-decoder} applies everywhere except {@code internal.encoding}, and {@code logging}
 *   everywhere except {@link #OBSERVER_DISPATCH};</li>
 *   <li>{@code provided-annotation-with-element} applies to files whose declared package is exported (see
 *   {@link ContractSupport#EXPORTED_PACKAGES}), not to their subpackages;</li>
 *   <li>{@code for-tests-call} applies to every call, except one in the file that declares the method it calls;</li>
 *   <li>{@code jws-algorithm-enumeration} applies everywhere except {@link #OIDC_LOGOUT_SUPPORT}, whose structural
 *   pre-parse of a stored ID token hint admits every algorithm name because the hint's real validation uses the
 *   client's own algorithms;</li>
 *   <li>{@code algorithm-set-complement} applies to {@code jose}, {@code internal.jose}, {@code oauth} and
 *   {@code oidc}, where enum sets are algorithm and protocol allowlists;</li>
 *   <li>{@code ml-dsa-engine-name}'s expression applies everywhere, and its attributed check everywhere except
 *   {@link #ML_DSA_NAME_FILES}, the two files that define the parameter sets' JCA names and the JOSE wire
 *   values;</li>
 *   <li>{@code verification-key-construction} applies everywhere except {@link #JWK_PARSER}, and
 *   {@code ml-dsa-verification-caller} everywhere except {@link #ML_DSA_VERIFICATION_CALLERS};</li>
 *   <li>{@code dpop-bound-token-caller} applies everywhere except {@link #DPOP_VALIDATOR},
 *   {@code dpop-confirmation-release} everywhere except {@link #DPOP_CONFIRMATION_FILES}, and
 *   {@code embedded-key-verification} everywhere except {@link #DPOP_PROOF}.</li>
 * </ul>
 * <p>
 * The M2 attributed checks:
 * <ul>
 *   <li>{@code provided-annotation-with-element} reports every use, anywhere in such a file (a package-private class,
 *   a private field or a {@code package-info.java} included), of an annotation whose type declares at least one element
 *   and comes from a provided-scope JAR (JSpecify, jsr305 or Error Prone annotations): a class on the analysis class
 *   path, neither in the analyzed sources nor in a JDK module, for example jsr305's {@code @GuardedBy("lock")} or
 *   Error Prone's {@code @InlineMe}. When such an annotation carries a value, even on a private field, javac 17 to 26
 *   (not 27) warns in a consumer that compiles against the class without the annotation JAR, which fails a
 *   {@code -Werror} build; a use that leaves every element to its default does not, but the rule reports the type, not
 *   the use, so a value added later cannot slip through.</li>
 *   <li>{@code p1363-signature-name} reports each string constant whose upper-case form ({@link Locale#ROOT}, as the
 *   JCA folds algorithm names) contains {@code INP1363FORMAT}: a literal (a text block, or one spelled with escapes,
 *   included) outside a string concatenation, and in a concatenation, each run of consecutive operands that are
 *   literals or constant variables, joined, however the concatenation is parenthesized, and reported once where the
 *   run starts. So {@code PREFIX + "P1363Format"}, {@code digest + "withECDSAin" + "P1363Format"} and a dotless i
 *   (U+0131) in place of the {@code i}, which JDK 17 and 27 both resolve to SunEC's P1363 signature, are found. A
 *   name completed at run time is not, and neither is a run that a numeric subexpression such as {@code (1000 + 363)}
 *   interrupts, because its value is not folded. The rule's regular expression finds the name in identifiers too,
 *   such as an enum constant whose {@code name()} would be handed to the JCA.</li>
 *   <li>{@code jca-provider-argument} reports a call, constructor or method reference whose target has a
 *   {@code java.security.Provider} parameter, or takes a provider's name: a {@code String} parameter where an
 *   overload of the same name and arity, declared in or inherited by the target's class, takes a {@code Provider}.
 *   That finds every engine class's {@code getInstance(algorithm, provider)}, and also
 *   {@code Certificate.verify(key, sigProvider)}, {@code X509CRL.verify(key, sigProvider)} and
 *   {@code EncryptedPrivateKeyInfo.getKeySpec(key, providerName)}, with no list of names or packages to keep up to
 *   date; a {@code String} that no overload pairs with a {@code Provider}, such as the mechanism type of XML
 *   signature's two-parameter {@code TransformService.getInstance}, is not reported. The JDK's three provider-name
 *   parameters (17 to 27, by a scan of its sources) that have no {@code Provider} overload are {@link #MEMBER_BANS}
 *   entries: {@code SealedObject.getObject(key, provider)}, the deprecated {@code javax.security.cert}
 *   {@code Certificate.verify(key, sigProvider)} and {@code PKIXParameters.setSigProvider(sigProvider)}.</li>
 *   <li>{@code for-tests-call} reports a javac-resolved call or method reference to a method whose name ends in
 *   {@code ForTests}, such as {@code HttpExchange.resolvedHttpClientForTests()}, unless the method is declared in the
 *   calling file. Such a test hook is public only so that tests in other packages can reach it (G8-4); main code that
 *   called it from elsewhere would make it a production path. The check resolves static imports and calls through an
 *   instance, and ignores the names in strings and comments; a hook reached by reflection is not found, as with every
 *   other attributed ban.</li>
 * </ul>
 * <p>
 * The 1.1.0 ML-DSA rules (R-PROT-3, R-PROT-5, R-KEY-3) keep algorithms that a later release adds out of existing
 * allowlists, bind each ML-DSA lookup to one parameter set, and keep every ML-DSA verification key behind the
 * degenerate-key rule:
 * <ul>
 *   <li>{@code jws-algorithm-enumeration} reports {@code JwsAlgorithm.values}, as a call, a method reference or a
 *   static import, and {@code allOf} or {@code range} over {@code JwsAlgorithm}, however qualified: a set built from
 *   every algorithm silently gains each one a later release adds.</li>
 *   <li>{@code algorithm-set-complement} reports {@code complementOf}, which gains every constant a later release adds
 *   in the same way.</li>
 *   <li>{@code ml-dsa-engine-name} reports a {@code getInstance} call that uses {@code getWireValue} before the end of
 *   its statement, because a JOSE wire value is not a JCA name. Its attributed check reports each string constant,
 *   found and joined across runs of constant operands exactly as for {@code p1363-signature-name}, whose upper-case
 *   form ({@link Locale#ROOT}, as the JCA folds names) without {@code -} and {@code _} is {@code MLDSA},
 *   {@code MLDSA44}, {@code MLDSA65} or {@code MLDSA87}, or that is the OID of an ML-DSA parameter set,
 *   {@code 2.16.840.1.101.3.4.3.17} to {@code .19}, with or without the JCA's {@code OID.} prefix. The family name
 *   would let a provider accept another parameter set's key, and a hand-written set name could drift from
 *   {@code MlDsaParameterSet}. So {@code ML_DSA_65}, {@code mldsa87}, a long s (U+017F, which upper-cases to S) in
 *   place of the S, {@code "ML-DSA-" + 44}, and {@code "ML-DSA-" + size}, whose constant run is the family name with a
 *   dash, are found; a message that mentions ML-DSA, a longer name such as {@code ML-DSA-65-ctx}, and a name whose
 *   every part is computed at run time are not.</li>
 *   <li>{@code verification-key-construction} reports a construction of {@code internal.jose.VerificationKey},
 *   by {@code new} or a constructor reference, outside {@code JwkParser}. The verifier does not apply the ML-DSA
 *   degenerate-key rule again (R-KEY-3): it relies on {@code JwkParser}, which checks an {@code AKP} key through
 *   {@code MlDsaPublicKeys.fromRaw}, being the one place that builds a verification key.</li>
 *   <li>{@code ml-dsa-verification-caller} reports a call or method reference to
 *   {@code SignatureVerifier.verifyMlDsa} outside {@code JwsVerifier}, whose keys are those {@code JwkParser}
 *   built, and the public {@code JwsSigner}, which verifies against the public key it checked at construction. Any
 *   other caller could pass a key that never met the degenerate-key rule.</li>
 * </ul>
 * <p>
 * The DPoP rules (INV-O13) keep a key-bound access token from passing as a bearer token, and keep every token from
 * vouching for itself:
 * <ul>
 *   <li>{@code dpop-bound-token-caller} reports a call or method reference to {@code validateDpopBound} of either
 *   access-token validator, or to {@code DpopBoundAccessToken.requireBoundTo}, outside
 *   {@code DpopAccessTokenValidator}, the one class that knows the proof's key.</li>
 *   <li>{@code dpop-confirmation-release} reports a use of the internal operations that skip the refusal of
 *   {@code cnf}, outside the two access-token validators and {@code JwtValidator}, which implements one of them.</li>
 *   <li>{@code embedded-key-verification} reports a use of {@code JwtProcessor.verifyWithEmbeddedKey} outside
 *   {@code DpopProof}: anyone can sign a token with a key they put in its header.</li>
 * </ul>
 * <p>
 * {@code mutable-static} (R4, G6-10) reports every static field that is not final, and every static final field
 * whose declared type, or the type of a value its initializer can take, is
 * <ul>
 *   <li>an array, unless that value is an empty array ({@code new T[0]} or <code>{}</code>);</li>
 *   <li>a {@code java.util.concurrent.atomic} type ({@code AtomicLong}, {@code LongAdder}, ...) or a subclass of
 *   one;</li>
 *   <li>a {@code StringBuilder} or {@code StringBuffer};</li>
 *   <li>a collection or map, unless that value comes from {@code List}, {@code Set} or {@code Map} {@code .of},
 *   {@code .ofEntries} or {@code .copyOf} (a blank final assigned in a static block is reported; the element types
 *   of such a collection are not examined).</li>
 * </ul>
 * The values an initializer can take are the initializer itself, without parentheses and casts, or each branch of a
 * conditional or switch expression, because javac types such an expression by the least upper bound of its branches,
 * which can hide a mutable type ({@code AtomicLong} and {@code AtomicInteger} meet at {@code Number}). A null literal
 * holds nothing. Interface constants are static final fields too. A reviewed exception is a row of
 * {@link #MUTABLE_STATIC_ALLOWLIST}, and a malformed, repeated or stale row is itself a violation.
 * <p>
 * Markdown documentation comments ({@code ///}, JEP 467) are banned too, because whether javac sees them depends on
 * the JDK that runs the contract tests, not on the source.
 * Every file must also sit in the directory of its declared package, so path-based exemptions cannot be gamed.
 * <p>
 * The banned hostname of the compromised public SAML test IdP (plan 14.4) is checked across every file in the
 * repository, binary files and base64 certificate blocks included, and the license header across every Java
 * source.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class SourcePolicyTests {
	/** D52's single near-verbatim vendor source; its wrapper and package-info keep all source checks. */
	static final String VENDORED_BCRYPT = "com/revetsec/internal/password/vendor/spring/BCrypt.java";
	/**
	 * The one class allowed to create the process-wide default JDK {@code HttpClient} (D36). It is exempt from
	 * {@code default-http-client} only; it may not create threads or executors of its own.
	 */
	static final String DEFAULT_HTTP_CLIENT_HOLDER = "com/revetsec/internal/http/DefaultHttpClientHolder.java";

	/**
	 * The one class allowed to use {@code java.util.logging} or {@code System.Logger} (G6-4, R16): it contains an
	 * observer's failure and logs it at {@code FINE} on the {@code com.revetsec} logger. It is exempt from
	 * {@code logging} only.
	 */
	static final String OBSERVER_DISPATCH = "com/revetsec/internal/ObserverDispatch.java";

	/**
	 * Reviewed exceptions to {@code mutable-static} (R4, G6-10), one row per field:
	 * <code>{"&lt;binary name of the declaring class&gt;", "&lt;field name&gt;", "&lt;why it is safe&gt;"}</code>,
	 * such as
	 * <code>{"com.revetsec.internal.Example$Table", "VALUES", "private lookup table, never written after class
	 * initialization"},</code>. The class is spelled the way violation messages print it ({@code Outer$Nested}).
	 * <p>
	 * Adding an exception is a one-line change: append a row, with its trailing comma. A row that is malformed (not
	 * exactly three values, or a blank value or one with surrounding whitespace), repeats an earlier row, or names no
	 * field this rule reports is a violation, so entries cannot go stale. Each row is a reviewed decision, and each
	 * arrives with the code that declares its field: in M1, the set-once accessor field in
	 * {@code internal.crypto.SealedStateAccess}.
	 */
	static final List<List<String>> MUTABLE_STATIC_ALLOWLIST = rows(new String[][]{
			{"com.revetsec.internal.issuer.IssuerStoreTransactionAccess", "REGISTERED",
					"Only the issuer transaction nestmate can install its immutable factory, once via compare-and-set"},
			{"com.revetsec.internal.jwks.RemoteKeySourceAccess", "REGISTERED",
					"Only RemoteJwksSource's nestmate can install its factory, once via compare-and-set"},
			{"com.revetsec.internal.StoreTimeAccess", "operations", "SCP-02 set-once time-condition accessor: "
					+ "volatile, locked writes, only StoreTemporalCondition nestmates install; duplicate registration rejected"},
			{"com.revetsec.internal.jose.JwtValidationAccess", "operations", "M4 shared HTTP deadline: set-once "
					+ "volatile accessor, locked writes, only JwtValidator's nestmate installs it"},
			{"com.revetsec.internal.oauth.OidcTransactionAccess", "operations", "M4-3 set-once accessor: volatile, "
					+ "written under a lock by OAuthClient's nestmate; duplicate or foreign installation rejected"},
			{"com.revetsec.internal.crypto.SealedStateAccess", "operations", "set-once accessor (G6-10, the JDK "
					+ "SharedSecrets pattern): volatile, written at most once, under a lock, by StateSealer's static "
					+ "initializer; a second set throws IllegalStateException"},
			{"com.revetsec.internal.password.Blake2b", "blake2b_IV", "D52 pinned C reference constants: "
					+ "private lookup array, never returned or written after class initialization"},
			{"com.revetsec.internal.password.Blake2b", "blake2b_sigma", "D52 pinned C reference constants: "
					+ "private round-schedule array, never returned or written after class initialization"},
	});

	private static final String INTERNAL_XML = "com/revetsec/internal/xml/";
	private static final String INTERNAL_JSON = "com/revetsec/internal/json/";
	private static final String INTERNAL_JOSE = "com/revetsec/internal/jose/";
	private static final String INTERNAL_CRYPTO = "com/revetsec/internal/crypto/";
	private static final String INTERNAL_ENCODING = "com/revetsec/internal/encoding/";
	private static final String SAML = "com/revetsec/saml/";
	private static final String SCIM = "com/revetsec/scim/";
	private static final String OAUTH = "com/revetsec/oauth/";
	private static final String JOSE = "com/revetsec/jose/";
	private static final String OIDC = "com/revetsec/oidc/";

	/**
	 * The files outside {@code internal.crypto} that hold sealing keys or open sealed state (R10).
	 */
	private static final Set<String> SEALER_FILES = Set.of("com/revetsec/StateSealer.java",
			"com/revetsec/SealingKey.java", OAUTH + "PendingAuthorizationResolver.java");

	/**
	 * The one file exempt from {@code jws-algorithm-enumeration} (R-PROT-3): its structural pre-parse of a stored ID
	 * token hint admits every {@code JwsAlgorithm}, because the hint's real validation checks the signature with the
	 * client's own algorithms.
	 */
	static final String OIDC_LOGOUT_SUPPORT = OIDC + "OidcLogoutSupport.java";

	/**
	 * The files exempt from {@code ml-dsa-engine-name}'s attributed check (R-PROT-5): {@code MlDsaParameterSet}, which
	 * holds each parameter set's JCA name, and {@code JwsAlgorithm}, whose wire values are the same strings. The rule's
	 * expression applies to them too.
	 */
	static final Set<String> ML_DSA_NAME_FILES = Set.of(INTERNAL_CRYPTO + "MlDsaParameterSet.java",
			JOSE + "JwsAlgorithm.java");

	/**
	 * The one file that may build a {@code VerificationKey} ({@code verification-key-construction}, R-KEY-3).
	 */
	static final String JWK_PARSER = INTERNAL_JOSE + "JwkParser.java";

	/**
	 * The files that may call {@code SignatureVerifier.verifyMlDsa} ({@code ml-dsa-verification-caller}, R-KEY-3):
	 * {@code JwsVerifier}, with a key that {@link #JWK_PARSER} built, and {@code JwsSigner}, with the public key it
	 * checked at construction.
	 */
	static final Set<String> ML_DSA_VERIFICATION_CALLERS = Set.of(INTERNAL_JOSE + "JwsVerifier.java",
			JOSE + "JwsSigner.java");

	/**
	 * The one file that may handle an access token whose {@code cnf} nobody has compared
	 * ({@code dpop-bound-token-caller}, INV-O13).
	 */
	static final String DPOP_VALIDATOR = OAUTH + "DpopAccessTokenValidator.java";

	/**
	 * The files that may use an operation that leaves {@code cnf} to its caller ({@code dpop-confirmation-release},
	 * INV-O13): the two access-token validators, which hand it on only as a {@code DpopBoundAccessToken}, and
	 * {@code JwtValidator}, which implements the JWT one.
	 */
	static final Set<String> DPOP_CONFIRMATION_FILES = Set.of(OAUTH + "JwtAccessTokenValidator.java",
			OAUTH + "TokenIntrospectionClient.java", JOSE + "JwtValidator.java");

	/**
	 * The one file that may verify a JWS with the key in its own header ({@code embedded-key-verification}, INV-O13).
	 */
	static final String DPOP_PROOF = OAUTH + "DpopProof.java";

	/**
	 * What {@code ml-dsa-engine-name} looks for in a string constant's upper-case form without {@code -} and
	 * {@code _}: the family name and each parameter set's name.
	 */
	private static final Set<String> ML_DSA_ENGINE_NAMES = Set.of("MLDSA", "MLDSA44", "MLDSA65", "MLDSA87");

	/**
	 * The OIDs of ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9881), which the JCA also resolves with an {@code OID.}
	 * prefix.
	 */
	private static final Set<String> ML_DSA_OIDS = Set.of("2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18",
			"2.16.840.1.101.3.4.3.19");
	private static final String JCA_OID_PREFIX = "OID.";

	/**
	 * What {@code p1363-signature-name} looks for in a string constant's upper-case form: the suffix of SunEC's
	 * IEEE P1363 (fixed-length r and s) ECDSA signature names, such as {@code SHA256withECDSAinP1363Format}.
	 */
	private static final String P1363_SIGNATURE_SUFFIX = "INP1363FORMAT";
	private static final String JCA_PROVIDER = "java.security.Provider";

	/**
	 * The name suffix of a test hook, a method that exists only for tests, such as
	 * {@code HttpExchange.resolvedHttpClientForTests()}: {@code for-tests-call} bans calling one from main code outside
	 * the file that declares it.
	 */
	static final String FOR_TESTS_SUFFIX = "ForTests";

	private static final String MUTABLE_STATIC_ALLOWLIST_NAME = "SourcePolicyTests.MUTABLE_STATIC_ALLOWLIST";
	private static final String ATOMIC_PACKAGE = "java.util.concurrent.atomic";

	/**
	 * The immutable collection factories that may initialize a static final collection or map.
	 */
	private static final Set<String> IMMUTABLE_COLLECTION_OWNERS = Set.of("java.util.List", "java.util.Set",
			"java.util.Map");
	private static final Set<String> IMMUTABLE_COLLECTION_FACTORIES = Set.of("of", "ofEntries", "copyOf");

	/**
	 * The hostname is assembled from parts so this file never contains it.
	 */
	private static final Pattern BANNED_HOSTNAME = Pattern.compile("saml" + "test" + "\\." + "id",
			Pattern.CASE_INSENSITIVE);

	/**
	 * Base64 blocks that may hide the hostname in a text file: PEM bodies and XML signature certificates.
	 */
	private static final Pattern BASE64_BLOCK = Pattern.compile(
			"-----BEGIN [A-Z0-9 ]+-----([A-Za-z0-9+/=\\s]+)-----END "
					+ "|<(?:[\\w.-]+:)?X509Certificate>([A-Za-z0-9+/=\\s]+)<");

	/**
	 * The published test kit's package, directory or artifact name, in code, text, a path or a POM.
	 */
	private static final Pattern TEST_KIT_REFERENCE = Pattern.compile("revetsec[./-]testkit");

	private static final String JAR_NOTICE_HEADER = "Revetsec\nCopyright 2026 Revetware LLC\n";

	static final String SYNCHRONIZED = "synchronized";
	static final String BACKGROUND_WORK = "background-work";
	static final String DEFAULT_HTTP_CLIENT = "default-http-client";
	static final String PRINT_STACK_TRACE = "print-stack-trace";
	static final String LOCALE_LESS_CASE_CONVERSION = "locale-less-case-conversion";
	static final String XML_FACTORY_OUTSIDE_INTERNAL_XML = "xml-factory-outside-internal-xml";
	static final String JVM_GLOBAL_MUTATION = "jvm-global-mutation";
	static final String MULTI_ARGUMENT_URI = "multi-argument-uri";
	static final String PACKAGE_PATH_MISMATCH = "package-path-mismatch";
	static final String MARKDOWN_DOC_COMMENT = "markdown-doc-comment";
	static final String CONSTANT_TIME_COMPARISON = "constant-time-comparison";
	static final String BYTE_COMPARISON = "byte-comparison";
	static final String ASCII_CASE_FOLD = "ascii-case-fold";
	static final String LOGGING = "logging";
	static final String MUTABLE_STATIC = "mutable-static";
	static final String PROVIDED_ANNOTATION_WITH_ELEMENT = "provided-annotation-with-element";
	static final String P1363_SIGNATURE_NAME = "p1363-signature-name";
	static final String JCA_PROVIDER_ARGUMENT = "jca-provider-argument";
	static final String RAW_BASE64URL_DECODER = "raw-base64url-decoder";
	static final String FOR_TESTS_CALL = "for-tests-call";
	static final String JWS_ALGORITHM_ENUMERATION = "jws-algorithm-enumeration";
	static final String ALGORITHM_SET_COMPLEMENT = "algorithm-set-complement";
	static final String ML_DSA_ENGINE_NAME = "ml-dsa-engine-name";
	static final String VERIFICATION_KEY_CONSTRUCTION = "verification-key-construction";
	static final String ML_DSA_VERIFICATION_CALLER = "ml-dsa-verification-caller";
	static final String ISSUER_STATUS_CALLER = "issuer-status-caller";
	static final String ISSUER_PROOF_CALLER = "issuer-proof-caller";
	static final String ISSUER_PROOF_BRIDGE = "issuer-proof-bridge";
	static final String DPOP_BOUND_TOKEN_CALLER = "dpop-bound-token-caller";
	static final String DPOP_CONFIRMATION_RELEASE = "dpop-confirmation-release";
	static final String EMBEDDED_KEY_VERIFICATION = "embedded-key-verification";

	/**
	 * Alternative IDs of the checks that are neither a regular expression nor a table entry.
	 */
	static final String SYNCHRONIZED_METHOD_ALTERNATIVE = SYNCHRONIZED + " method modifier";
	static final String SYNCHRONIZED_STATEMENT_ALTERNATIVE = SYNCHRONIZED + " statement";
	static final String PACKAGE_PATH_MISMATCH_ALTERNATIVE = PACKAGE_PATH_MISMATCH + " declared package";
	static final String MARKDOWN_DOC_COMMENT_ALTERNATIVE = MARKDOWN_DOC_COMMENT + " /// line comment";
	static final String MUTABLE_STATIC_NON_FINAL_ALTERNATIVE = MUTABLE_STATIC + " non-final static field";
	static final String MUTABLE_STATIC_ARRAY_ALTERNATIVE = MUTABLE_STATIC + " static final non-empty array";
	static final String MUTABLE_STATIC_ATOMIC_ALTERNATIVE = MUTABLE_STATIC + " static final " + ATOMIC_PACKAGE
			+ " type";
	static final String MUTABLE_STATIC_STRING_BUILDER_ALTERNATIVE = MUTABLE_STATIC
			+ " static final StringBuilder or StringBuffer";
	static final String MUTABLE_STATIC_COLLECTION_ALTERNATIVE = MUTABLE_STATIC + " static final collection or map "
			+ "not initialized by List, Set or Map .of, .ofEntries or .copyOf";
	static final String PROVIDED_ANNOTATION_WITH_ELEMENT_ALTERNATIVE = PROVIDED_ANNOTATION_WITH_ELEMENT
			+ " provided-scope annotation type with elements, in a file of an exported package";
	static final String P1363_SIGNATURE_NAME_ALTERNATIVE = P1363_SIGNATURE_NAME
			+ " string constant whose upper-case form contains " + P1363_SIGNATURE_SUFFIX;
	static final String JCA_PROVIDER_OBJECT_ALTERNATIVE = JCA_PROVIDER_ARGUMENT + " target with a " + JCA_PROVIDER
			+ " parameter";
	static final String JCA_PROVIDER_NAME_ALTERNATIVE = JCA_PROVIDER_ARGUMENT + " String parameter where an overload of "
			+ "the same name and arity takes a " + JCA_PROVIDER;
	static final String FOR_TESTS_CALL_ALTERNATIVE = FOR_TESTS_CALL + " call or method reference to a method whose name "
			+ "ends in " + FOR_TESTS_SUFFIX + ", declared outside the calling file";
	static final String ML_DSA_ENGINE_NAME_ALTERNATIVE = ML_DSA_ENGINE_NAME + " string constant whose upper-case form "
			+ "without - and _ is one of " + ML_DSA_ENGINE_NAMES.stream().sorted().toList() + ", or that is an ML-DSA "
			+ "OID with or without " + JCA_OID_PREFIX + ", outside " + ML_DSA_NAME_FILES.stream().sorted().toList();

	/**
	 * One banned construct: an ID used in messages, the regular-expression alternatives that detect it textually
	 * (a rule detected only by javac-attributed checks has none), the source files it applies to (paths relative to
	 * the source root, with {@code /}), and why it is banned.
	 */
	static final class Rule {
		private final String id;
		private final List<String> alternatives;
		private final List<Pattern> patterns;
		private final Predicate<String> appliesTo;
		private final String reason;

		Rule(@NonNull String id, @NonNull List<@NonNull String> alternatives, @NonNull Predicate<@NonNull String> appliesTo, @NonNull String reason) {
			this.id = id;
			this.alternatives = List.copyOf(alternatives);
			this.patterns = alternatives.stream().map(regex -> Pattern.compile(regex, Pattern.MULTILINE)).toList();
			this.appliesTo = appliesTo;
			this.reason = reason;
		}

		@NonNull String getId() {
			return this.id;
		}

		@NonNull String alternativeId(int index) {
			return this.id + " /" + this.alternatives.get(index) + "/";
		}
	}

	/**
	 * A banned method or constructor, matched on javac-resolved method calls, method references, instance creations
	 * (anonymous classes included) and explicit {@code super(...)} or {@code this(...)} calls: a member whose name
	 * matches {@code names} ({@code <init>} for constructors), declared in {@code owner} or any subtype of it, with a
	 * parameter count from {@code minimumParameters} to {@code maximumParameters}.
	 */
	static final class MemberBan {
		private final String ruleId;
		private final String owner;
		private final Pattern names;
		private final int minimumParameters;
		private final int maximumParameters;

		MemberBan(@NonNull String ruleId, @NonNull String owner, @NonNull String names) {
			this(ruleId, owner, names, 0, Integer.MAX_VALUE);
		}

		MemberBan(@NonNull String ruleId, @NonNull String owner, @NonNull String names, int minimumParameters, int maximumParameters) {
			this.ruleId = ruleId;
			this.owner = owner;
			this.names = Pattern.compile(names);
			this.minimumParameters = minimumParameters;
			this.maximumParameters = maximumParameters;
		}

		@NonNull String alternativeId() {
			return this.ruleId + " " + this.owner + "#/" + this.names.pattern() + "/ with " + this.minimumParameters
					+ (this.maximumParameters == Integer.MAX_VALUE ? " or more" : " to " + this.maximumParameters)
					+ " parameters";
		}
	}

	/**
	 * A banned supertype: no named class may extend or implement {@code owner}, directly or indirectly.
	 */
	static final class SupertypeBan {
		private final String ruleId;
		private final String owner;

		SupertypeBan(@NonNull String ruleId, @NonNull String owner) {
			this.ruleId = ruleId;
			this.owner = owner;
		}

		@NonNull String alternativeId() {
			return this.ruleId + " class extending or implementing " + this.owner;
		}
	}

	/**
	 * One finding: the rule, the file (relative to the source root) and line, which alternative found it, and for
	 * {@code mutable-static} the field, as {@code <binary class name>#<field name>} (empty otherwise).
	 */
	static final class Detection {
		private final String ruleId;
		private final String path;
		private final int line;
		private final String alternativeId;
		private final String subject;

		Detection(@NonNull String ruleId, @NonNull String path, int line, @NonNull String alternativeId) {
			this(ruleId, path, line, alternativeId, "");
		}

		Detection(@NonNull String ruleId, @NonNull String path, int line, @NonNull String alternativeId, @NonNull String subject) {
			this.ruleId = ruleId;
			this.path = path;
			this.line = line;
			this.alternativeId = alternativeId;
			this.subject = subject;
		}

		/**
		 * {@code <rule> <path>:<line>}, the prefix of the violation message.
		 */
		@NonNull String getKey() {
			return this.ruleId + " " + this.path + ":" + this.line;
		}

		@NonNull String getAlternativeId() {
			return this.alternativeId;
		}

		/**
		 * {@code <key>: [<subjects>: ]<reason>}, where {@code subjects} are the fields reported on this line.
		 */
		@NonNull String getMessage(@NonNull Collection<@NonNull String> subjects) {
			return getKey() + ": " + (subjects.isEmpty() ? "" : String.join(", ", subjects) + ": ")
					+ rule(this.ruleId).reason;
		}
	}

	static final List<Rule> MAIN_SOURCE_RULES = List.of(
			new Rule(SYNCHRONIZED, List.of(), SourcePolicyTests::everywhere,
					"use ReentrantLock; monitors pin virtual threads on JDK 17 and 21 (R4)"),
			new Rule(BACKGROUND_WORK, List.of("\\bScheduledExecutorService\\b"), SourcePolicyTests::everywhere,
					"Revetsec code starts no threads, executors, timers or cleaners and uses no shared pool, and "
							+ "refreshes run on caller threads; the JDK HttpClient's own threads are D36's documented "
							+ "exception (R4)"),
			new Rule(DEFAULT_HTTP_CLIENT, List.of("\\bHttpClient\\s*(?:\\.|::)\\s*(?:newHttpClient|newBuilder)\\b"),
					path -> !path.equals(DEFAULT_HTTP_CLIENT_HOLDER),
					"only " + DEFAULT_HTTP_CLIENT_HOLDER + " creates the default HttpClient (D36)"),
			new Rule("insecure-random", List.of(
					"\\bjava\\s*\\.\\s*util\\s*\\.\\s*Random\\b",
					"\\bjava\\s*\\.\\s*util\\s*\\.\\s*SplittableRandom\\b",
					"\\bjava\\s*\\.\\s*util\\s*\\.\\s*concurrent\\s*\\.\\s*ThreadLocalRandom\\b",
					"\\bjava\\s*\\.\\s*util\\s*\\.\\s*random\\b",
					"(?<![\\w.$])Random\\b",
					"(?<![\\w.$])SplittableRandom\\b",
					"(?<![\\w.$])ThreadLocalRandom\\b",
					"(?<![\\w.$])RandomGenerator\\b",
					"(?<![\\w.$])RandomGeneratorFactory\\b",
					"\\bMath\\s*(?:\\.|::)\\s*random\\b",
					"\\bStrictMath\\s*(?:\\.|::)\\s*random\\b"),
					SourcePolicyTests::everywhere, "use the instance SecureRandom behind the entropy seam (R6)"),
			new Rule("console-output", List.of("\\bSystem\\s*\\.\\s*out\\b", "\\bSystem\\s*\\.\\s*err\\b"),
					SourcePolicyTests::everywhere, "Revetsec never writes to System.out or System.err (R16)"),
			new Rule(PRINT_STACK_TRACE, List.of(), SourcePolicyTests::everywhere,
					"stack traces may carry secrets and must not be printed (R9, R16)"),
			new Rule(LOCALE_LESS_CASE_CONVERSION, List.of(), SourcePolicyTests::everywhere, "pass Locale.ROOT (R18)"),
			new Rule(XML_FACTORY_OUTSIDE_INTERNAL_XML, List.of(), path -> !path.startsWith(INTERNAL_XML),
					"XML parsers and transformers are created only by the hardened factories in internal.xml"),
			new Rule("xpath-in-saml", List.of("\\bXPath\\w*", "\\bjavax\\s*\\.\\s*xml\\s*\\.\\s*xpath\\b"),
					path -> path.startsWith(SAML) || path.startsWith(INTERNAL_XML),
					"SAML processing walks the verified DOM by namespace and never uses XPath (14.6)"),
			new Rule("non-namespace-dom-lookup", List.of("\\bgetElementsByTagName\\b"),
					path -> path.startsWith(SAML) || path.startsWith(INTERNAL_XML),
					"use getElementsByTagNameNS; unqualified lookups enable wrapping attacks (14.6)"),
			new Rule("java-deserialization", List.of("\\bObjectInputStream\\b", "\\bXMLDecoder\\b"),
					SourcePolicyTests::everywhere, "Java object deserialization is never used"),
			new Rule("set-accessible",
					List.of("\\bsetAccessible\\b", "\\btrySetAccessible\\b", "\\bprivateLookupIn\\b"),
					SourcePolicyTests::everywhere, "no reflection into private members (R19)"),
			new Rule("sun-internal-api", List.of("(?<![\\w.$])sun\\s*\\.\\s*(?:misc|reflect|security|nio|net|util"
							+ "|io|invoke|awt|font|java2d|rmi|management|tools|jvmstat|text|launcher|print|swing"
							+ "|instrument)\\b"),
					SourcePolicyTests::everywhere, "sun.* is JDK-internal"),
			new Rule("mime-base64-decoder", List.of("\\bgetMimeDecoder\\b"), SourcePolicyTests::everywhere,
					"the MIME decoder silently skips illegal characters (14.6)"),
			new Rule("service-loader", List.of("\\bServiceLoader\\b"), SourcePolicyTests::everywhere,
					"no ServiceLoader (R4)"),
			// The setters are javac-resolved MEMBER_BANS, so a static setter called through an instance or an
			// expression (connection.setDefaultSSLSocketFactory, Locale.ROOT.setDefault) is caught too. The live
			// Properties object that System.getProperties() returns is the one thing text must catch.
			new Rule(JVM_GLOBAL_MUTATION, List.of("\\bSystem\\s*(?:\\.|::)\\s*getProperties\\b"),
					SourcePolicyTests::everywhere, "Revetsec never mutates JVM-global settings (R4)"),
			new Rule(MULTI_ARGUMENT_URI, List.of(), SourcePolicyTests::everywhere,
					"multi-argument URI constructors re-encode components and let parameters inject; build the string "
							+ "with the internal encoders and use a single-argument constructor (14.6)"),
			new Rule(CONSTANT_TIME_COMPARISON, List.of(), SourcePolicyTests::handlesSealingKeys,
					"String and Arrays equality return at the first difference: compare keys, tags (Hmac's "
							+ "included), kids and other sealed state through internal.crypto.ConstantTime "
							+ "(MessageDigest.isEqual), and names through enums or switch; only the public-key and "
							+ "signature helpers (EcdsaSignatures, EcCurve, EcPublicKeys, RsaPublicKeys, "
							+ "Ed25519PublicKeys and SignatureVerifier) may also range-check public values with "
							+ "BigInteger.compareTo (R10, M2-7)"),
			new Rule(BYTE_COMPARISON, List.of(), path -> path.startsWith(INTERNAL_JOSE) || path.startsWith(OAUTH),
					"compare bytes through internal.crypto.ConstantTime: Arrays and ByteBuffer comparisons return at "
							+ "the first difference, and ConstantTime is the one caller of MessageDigest.isEqual; String "
							+ "equality on public JOSE values stays allowed (R10, M2-10)"),
			new Rule(ASCII_CASE_FOLD, List.of("\\bCASE_INSENSITIVE_ORDER\\b"),
					path -> path.startsWith(SCIM) || path.startsWith(INTERNAL_JSON) || path.startsWith(INTERNAL_JOSE),
					"fold case with internal.json.AsciiCase; the JDK's case-insensitive comparisons and case mappings "
							+ "also fold non-ASCII letters, even with Locale.ROOT (dotless i uppercases to I, and the "
							+ "Kelvin sign lowercases to k), so SCIM names or JOSE typ media types that differ would be "
							+ "treated as one (G7-7, M2-4)"),
			new Rule(LOGGING, List.of(
					"\\bjava\\s*\\.\\s*util\\s*\\.\\s*logging\\b",
					"\\bSystem\\s*\\.\\s*Logger(?:Finder)?\\b"),
					path -> !path.equals(OBSERVER_DISPATCH),
					"only " + OBSERVER_DISPATCH + " logs, and only a contained observer failure; everything else "
							+ "reports through observers (G6-4, R16)"),
			new Rule(MUTABLE_STATIC, List.of(), SourcePolicyTests::everywhere,
					"no mutable static state: make the field final and immutable (List, Set or Map .of or .copyOf for "
							+ "collections), or add a reviewed row to " + MUTABLE_STATIC_ALLOWLIST_NAME + " (R4, G6-10)"),
			// Scoped by the declared package, in the attributed check: only files whose package is exported.
			new Rule(PROVIDED_ANNOTATION_WITH_ELEMENT, List.of(), SourcePolicyTests::everywhere,
					"no provided-scope annotation whose type has elements (jsr305 @GuardedBy, Error Prone @InlineMe) in "
							+ "a file of an exported package: when one carries a value, even on a private field, javac 17 "
							+ "to 26 warns in a consumer that compiles against the class without the annotation JAR, which "
							+ "fails -Werror builds; document lock ownership in a comment instead (M2-10)"),
			// The expression finds the name in identifiers (an enum constant whose name() would be handed to the JCA);
			// string constants are the attributed check's, because text cannot join them.
			new Rule(P1363_SIGNATURE_NAME, List.of("(?i)inP1363Format"), SourcePolicyTests::everywhere,
					"verify ECDSA through the DER-encoded SHAxxxwithECDSA names, after internal.crypto's exact-length "
							+ "and range checks; SunEC's P1363 form accepts signatures that are too short, so it stays a "
							+ "test oracle (G8-3, INV-J5)"),
			new Rule(JCA_PROVIDER_ARGUMENT, List.of(),
					path -> path.startsWith(INTERNAL_JOSE) || path.startsWith(INTERNAL_CRYPTO)
							|| path.equals("com/revetsec/jose/JwsSigner.java"),
					"name the algorithm and let the JCA choose the provider: algorithm names are pinned and providers "
							+ "are not, so Revetsec works with any JCA provider, including hardware-backed and "
							+ "approved-mode ones (INV-G10)"),
			new Rule(RAW_BASE64URL_DECODER, List.of(), path -> !path.startsWith(INTERNAL_ENCODING),
					"decode base64url through internal.encoding.Base64Url; the JDK's URL decoder accepts padding and "
							+ "non-canonical trailing bits, so one value would have several encodings (RFC 7515 section 2, "
							+ "INV-J7)"),
			// Scoped per call, in the attributed check: a hook may be called in the file that declares it.
			new Rule(FOR_TESTS_CALL, List.of(), SourcePolicyTests::everywhere,
					"a *" + FOR_TESTS_SUFFIX + " method is a test hook, public only so that tests in other packages can "
							+ "reach it; main code calls one only in the file that declares it, so a hook never becomes a "
							+ "production path (G8-4)"),
			new Rule(JWS_ALGORITHM_ENUMERATION, List.of(
					"\\bJwsAlgorithm\\s*(?:\\.|::)\\s*values\\b",
					"\\ballOf\\s*\\(\\s*(?:[\\w$]+\\s*\\.\\s*)*JwsAlgorithm\\s*\\.\\s*class\\b",
					"\\brange\\s*\\(\\s*(?:[\\w$]+\\s*\\.\\s*)*JwsAlgorithm\\s*\\."),
					path -> !path.equals(OIDC_LOGOUT_SUPPORT),
					"name the algorithms of an allowlist: a set built from every JwsAlgorithm silently gains each "
							+ "algorithm a later release adds (R-PROT-3)"),
			new Rule(ALGORITHM_SET_COMPLEMENT, List.of("\\bcomplementOf\\b"),
					path -> path.startsWith(JOSE) || path.startsWith(INTERNAL_JOSE) || path.startsWith(OAUTH)
							|| path.startsWith(OIDC),
					"a complement silently gains every constant a later release adds; name the members (R-PROT-3)"),
			// The expression finds a JOSE wire value handed to the JCA; string constants are the attributed check's,
			// because text cannot join them, and that check alone exempts ML_DSA_NAME_FILES.
			new Rule(ML_DSA_ENGINE_NAME, List.of("\\bgetInstance\\s*\\([^;]*\\bgetWireValue\\b"),
					SourcePolicyTests::everywhere,
					"look up ML-DSA through MlDsaParameterSet.getStandardName(); the family name ML-DSA would accept "
							+ "another parameter set's key (R-PROT-5)"),
			new Rule(VERIFICATION_KEY_CONSTRUCTION, List.of(), path -> !path.equals(JWK_PARSER),
					"only JwkParser builds a VerificationKey, after every key rule; the verifier relies on that and does "
							+ "not apply the ML-DSA degenerate-key rule again (R-KEY-3)"),
			new Rule(ML_DSA_VERIFICATION_CALLER, List.of(), path -> !ML_DSA_VERIFICATION_CALLERS.contains(path),
					"verify ML-DSA through JwsVerifier, with a key JwkParser built, or in JwsSigner, against the public "
							+ "key it checked; any other key may never have met the degenerate-key rule (R-KEY-3)"),
			new Rule(ISSUER_STATUS_CALLER, List.of(), path -> !path.equals(OAUTH + "server/OAuthIssuerTokenStatus.java"),
					"only issuer recognition may defer both cnf and time checks (INV-A8)"),
			new Rule(ISSUER_PROOF_CALLER, List.of(), path -> !path.equals(OAUTH + "server/OAuthAuthorizationServer.java"),
					"only the issuer can supply a verified request key to the issuer proof bridge (INV-A8)"),
			new Rule(ISSUER_PROOF_BRIDGE, List.of(), path -> !path.equals(OAUTH + "OAuthClient.java"),
					"only the internal issuer proof bridge may supply a checked DPoP thumbprint (INV-A8)"),
			new Rule(DPOP_BOUND_TOKEN_CALLER, List.of(), path -> !path.equals(DPOP_VALIDATOR),
					"only DpopAccessTokenValidator may ask for a token whose cnf nobody has compared, because only it "
							+ "knows the proof's key (INV-O13)"),
			new Rule(DPOP_CONFIRMATION_RELEASE, List.of(), path -> !DPOP_CONFIRMATION_FILES.contains(path),
					"refuse cnf: leaving it to a caller is for the DPoP path alone, or a key-bound token would pass as a "
							+ "bearer token (INV-O13)"),
			new Rule(EMBEDDED_KEY_VERIFICATION, List.of(), path -> !path.equals(DPOP_PROOF),
					"only a DPoP proof is verified with the key in its own header; for anything else that key proves "
							+ "nothing (INV-O13)"),
			new Rule(PACKAGE_PATH_MISMATCH, List.of(), SourcePolicyTests::everywhere,
					"a file must sit in the directory of its declared package, or path-based exemptions do not hold"),
			new Rule(MARKDOWN_DOC_COMMENT, List.of(), SourcePolicyTests::everywhere,
					"use /** */ Javadoc; JDK 17/21 tooling ignores /// Markdown doc comments, so R20 and @since would "
							+ "pass or fail depending on the JDK (JEP 467)"));

	/**
	 * Banned methods and constructors, checked on javac-resolved references (see {@link MemberBan}).
	 */
	static final List<MemberBan> MEMBER_BANS = List.of(
			new MemberBan(BACKGROUND_WORK, "java.lang.Thread", "<init>"),
			new MemberBan(BACKGROUND_WORK, "java.lang.Thread", "start"),
			new MemberBan(BACKGROUND_WORK, "java.util.Timer", "<init>"),
			new MemberBan(BACKGROUND_WORK, "java.util.TimerTask", "<init>"),
			new MemberBan(BACKGROUND_WORK, "java.util.concurrent.Executor", "<init>"),
			new MemberBan(BACKGROUND_WORK, "java.util.concurrent.Executors", ".*"),
			new MemberBan(BACKGROUND_WORK, "java.util.concurrent.ForkJoinPool", "commonPool"),
			new MemberBan(BACKGROUND_WORK, "java.util.concurrent.ForkJoinTask", "fork|invokeAll"),
			new MemberBan(BACKGROUND_WORK, "java.util.concurrent.CompletionStage", "\\w+Async"),
			new MemberBan(BACKGROUND_WORK, "java.util.concurrent.CompletableFuture",
					"orTimeout|completeOnTimeout|delayedExecutor|defaultExecutor"),
			new MemberBan(BACKGROUND_WORK, "java.lang.ref.Cleaner", "create"),
			new MemberBan(BACKGROUND_WORK, "java.util.Collection", "parallelStream"),
			new MemberBan(BACKGROUND_WORK, "java.util.stream.BaseStream", "parallel"),
			new MemberBan(BACKGROUND_WORK, "java.util.Arrays", "parallel\\w+"),
			new MemberBan(PRINT_STACK_TRACE, "java.lang.Throwable", "printStackTrace"),
			new MemberBan(PRINT_STACK_TRACE, "java.lang.Thread", "dumpStack"),
			new MemberBan(LOCALE_LESS_CASE_CONVERSION, "java.lang.String", "toLowerCase|toUpperCase", 0, 0),
			new MemberBan(XML_FACTORY_OUTSIDE_INTERNAL_XML, "javax.xml.parsers.DocumentBuilderFactory", "new\\w*"),
			new MemberBan(XML_FACTORY_OUTSIDE_INTERNAL_XML, "javax.xml.parsers.SAXParserFactory", "new\\w*"),
			new MemberBan(XML_FACTORY_OUTSIDE_INTERNAL_XML, "javax.xml.transform.TransformerFactory", "new\\w*"),
			new MemberBan(XML_FACTORY_OUTSIDE_INTERNAL_XML, "javax.xml.validation.SchemaFactory", "new\\w*"),
			new MemberBan(XML_FACTORY_OUTSIDE_INTERNAL_XML, "javax.xml.stream.XMLInputFactory", "new\\w*"),
			new MemberBan(XML_FACTORY_OUTSIDE_INTERNAL_XML, "javax.xml.xpath.XPathFactory", "new\\w*"),
			new MemberBan(XML_FACTORY_OUTSIDE_INTERNAL_XML, "org.xml.sax.helpers.XMLReaderFactory", "create\\w*"),
			new MemberBan(MULTI_ARGUMENT_URI, "java.net.URI", "<init>", 2, Integer.MAX_VALUE),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.lang.System",
					"setProperty|clearProperty|setProperties|setSecurityManager|setOut|setErr|setIn"),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.security.Security",
					"setProperty|addProvider|insertProviderAt|removeProvider"),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.util.Locale", "setDefault"),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.util.TimeZone", "setDefault"),
			new MemberBan(JVM_GLOBAL_MUTATION, "javax.net.ssl.SSLContext", "setDefault"),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.net.Authenticator", "setDefault"),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.net.CookieHandler", "setDefault"),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.net.ProxySelector", "setDefault"),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.net.ResponseCache", "setDefault"),
			// Covers HttpsURLConnection's setDefaultHostnameVerifier and setDefaultSSLSocketFactory (a subtype), and
			// the instance method setDefaultUseCaches(boolean), which also sets the JVM-wide default.
			new MemberBan(JVM_GLOBAL_MUTATION, "java.net.URLConnection",
					"setDefault\\w*|setContentHandlerFactory|setFileNameMap"),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.net.HttpURLConnection", "setFollowRedirects"),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.net.URL", "setURLStreamHandlerFactory"),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.net.Socket", "setSocketImplFactory"),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.lang.Thread", "setDefaultUncaughtExceptionHandler"),
			new MemberBan(JVM_GLOBAL_MUTATION, "java.security.Policy", "setPolicy"),
			new MemberBan(CONSTANT_TIME_COMPARISON, "java.util.Arrays", "equals"),
			new MemberBan(CONSTANT_TIME_COMPARISON, "java.lang.String", "equals|contentEquals"),
			// Every early-exit byte comparison the JDK offers: Arrays and ByteBuffer (whose MappedByteBuffer subclass
			// inherits them), and Objects.deepEquals, which compares two byte arrays with Arrays.equals.
			// MessageDigest.isEqual is constant time, but reached only through ConstantTime.
			new MemberBan(BYTE_COMPARISON, "java.util.Arrays", "equals|deepEquals|mismatch|compare|compareUnsigned"),
			new MemberBan(BYTE_COMPARISON, "java.nio.ByteBuffer", "equals|compareTo|mismatch"),
			new MemberBan(BYTE_COMPARISON, "java.util.Objects", "deepEquals"),
			new MemberBan(BYTE_COMPARISON, "java.security.MessageDigest", "isEqual"),
			new MemberBan(RAW_BASE64URL_DECODER, "java.util.Base64", "getUrlDecoder"),
			// The JDK's provider-name parameters (17 to 27) that no Provider overload pairs with, so the attributed
			// jca-provider-argument check cannot find them: SealedObject.getObject(key, provider), the deprecated
			// javax.security.cert verify(key, sigProvider), and PKIXParameters.setSigProvider(sigProvider).
			new MemberBan(JCA_PROVIDER_ARGUMENT, "javax.crypto.SealedObject", "getObject", 2, 2),
			new MemberBan(JCA_PROVIDER_ARGUMENT, "javax.security.cert.Certificate", "verify", 2, 2),
			new MemberBan(JCA_PROVIDER_ARGUMENT, "java.security.cert.PKIXParameters", "setSigProvider"),
			new MemberBan(ASCII_CASE_FOLD, "java.lang.String", "equalsIgnoreCase|compareToIgnoreCase"),
			// regionMatches(boolean ignoreCase, int, String, int, int); the four-parameter form is case-sensitive.
			new MemberBan(ASCII_CASE_FOLD, "java.lang.String", "regionMatches", 5, 5),
			// equalsIgnoreCase's relatives: a fold through the JDK's case mappings, even with Locale.ROOT, merges names
			// that AsciiCase keeps apart (the locale-less forms are locale-less-case-conversion everywhere).
			new MemberBan(ASCII_CASE_FOLD, "java.lang.String", "toLowerCase|toUpperCase", 1, 1),
			new MemberBan(ASCII_CASE_FOLD, "java.lang.Character", "toLowerCase|toUpperCase|toTitleCase"),
			// Text finds java.util.logging and System.Logger wherever they are named. These catch what text cannot:
			// System.getLogger or LoggerFinder reached through a static import, and calls on a logger obtained
			// from elsewhere without naming its type.
			new MemberBan(LOGGING, "java.lang.System", "getLogger"),
			new MemberBan(LOGGING, "java.lang.System.Logger", ".*"),
			new MemberBan(LOGGING, "java.lang.System.LoggerFinder", ".*"),
			new MemberBan(LOGGING, "java.util.logging.Logger", ".*"),
			new MemberBan(VERIFICATION_KEY_CONSTRUCTION, "com.revetsec.internal.jose.VerificationKey", "<init>"),
			new MemberBan(ML_DSA_VERIFICATION_CALLER, "com.revetsec.internal.crypto.SignatureVerifier", "verifyMlDsa"),
			new MemberBan(ISSUER_STATUS_CALLER, "com.revetsec.internal.jose.JwtValidationAccess.Operations", "validateIssuerStatus"),
			new MemberBan(ISSUER_PROOF_CALLER, "com.revetsec.internal.oauth.OidcTransactionAccess.Operations", "validateIssuerProof"),
			new MemberBan(ISSUER_PROOF_BRIDGE, "com.revetsec.oauth.DpopAccessTokenValidator", "validateForIssuer"),
			new MemberBan(DPOP_BOUND_TOKEN_CALLER, "com.revetsec.oauth.JwtAccessTokenValidator", "validateDpopBound"),
			new MemberBan(DPOP_BOUND_TOKEN_CALLER, "com.revetsec.oauth.TokenIntrospectionClient", "validateDpopBound"),
			new MemberBan(DPOP_BOUND_TOKEN_CALLER, "com.revetsec.oauth.DpopBoundAccessToken", "requireBoundTo"),
			new MemberBan(DPOP_CONFIRMATION_RELEASE, "com.revetsec.internal.jose.JwtValidationAccess.Operations",
					"validateDpopBound"),
			new MemberBan(DPOP_CONFIRMATION_RELEASE, "com.revetsec.internal.jose.JwtClaimsPolicy", "forDpopBinding"),
			new MemberBan(DPOP_CONFIRMATION_RELEASE, "com.revetsec.oauth.IntrospectionResponse", "validateDpopBound"),
			new MemberBan(EMBEDDED_KEY_VERIFICATION, "com.revetsec.internal.jose.JwtProcessor", "verifyWithEmbeddedKey"));

	/**
	 * Banned supertypes for named classes (see {@link SupertypeBan}); instances of anonymous subclasses are caught by
	 * the constructor bans.
	 */
	static final List<SupertypeBan> SUPERTYPE_BANS = List.of(
			new SupertypeBan(BACKGROUND_WORK, "java.lang.Thread"),
			new SupertypeBan(BACKGROUND_WORK, "java.util.TimerTask"),
			new SupertypeBan(BACKGROUND_WORK, "java.util.concurrent.Executor"));

	private static final Map<String, Rule> RULES_BY_ID = MAIN_SOURCE_RULES.stream()
			.collect(Collectors.toMap(Rule::getId, rule -> rule, (first, second) -> first, LinkedHashMap::new));

	private static boolean everywhere(@NonNull String relativePath) {
		return true;
	}

	private static boolean handlesSealingKeys(@NonNull String relativePath) {
		return relativePath.startsWith(INTERNAL_CRYPTO) || SEALER_FILES.contains(relativePath);
	}

	/**
	 * The rows of an allowlist written as a {@code String[][]} literal, which, unlike an argument list, allows a
	 * trailing comma.
	 */
	private static @NonNull List<@NonNull List<@NonNull String>> rows(@NonNull String @NonNull [] @NonNull [] rows) {
		return Arrays.stream(rows).map(row -> List.of(row)).toList();
	}

	@Test
	void mainSourcesFollowSourcePolicy() throws IOException {
		ContractSupport.assertNoViolations("Source policy violations",
				findViolations(ContractSupport.repositoryRoot().resolve("src/main/java")));
	}

	// The test kit signs whatever a test asks for, so the published library must neither load it nor lead to it.
	@Test
	void corePublishesNoReferenceToTheTestKit() throws IOException {
		Path root = ContractSupport.repositoryRoot();
		ContractSupport.assertNoViolations("Core main files that name the test kit",
				findTestKitReferences(root.resolve("src/main")));
		Assertions.assertFalse(namesTestKit(Files.readString(root.resolve("pom.xml"), StandardCharsets.UTF_8)),
				"The core POM must not name the test kit");
	}

	@Test
	void testKitReferencesAreFoundInCodeTextAndServiceFiles(@TempDir @NonNull Path root) throws IOException {
		Map<String, String> files = Map.of(
				"java/Code.java", "import com.revetsec.testkit.FakeOidcProvider;",
				"java/Text.java", "class Text { String name = \"com.revetsec.test\\u006bit.FakeOidcProvider\"; }",
				"resources/META-INF/services/x", "com/revetsec/testkit/FakeOidcProvider",
				"resources/pom.xml", "<artifactId>revetsec-testkit</artifactId>",
				"java/Clean.java", "import com.revetsec.testing.CannedHttpClient;");
		for (Map.Entry<String, String> file : files.entrySet()) {
			Path path = root.resolve(file.getKey());
			Files.createDirectories(path.getParent());
			Files.writeString(path, file.getValue(), StandardCharsets.UTF_8);
		}

		Assertions.assertEquals(List.of("java/Code.java", "java/Text.java", "resources/META-INF/services/x",
				"resources/pom.xml"), findTestKitReferences(root));
	}

	private static @NonNull List<@NonNull String> findTestKitReferences(@NonNull Path mainRoot) throws IOException {
		try (Stream<Path> paths = Files.walk(mainRoot)) {
			List<String> found = new ArrayList<>();
			for (Path file : paths.filter(Files::isRegularFile).toList())
				if (namesTestKit(Files.readString(file, StandardCharsets.ISO_8859_1)))
					found.add(ContractSupport.relativePath(mainRoot, file));
			found.sort(null);
			return List.copyOf(found);
		}
	}

	private static boolean namesTestKit(@NonNull String content) {
		return TEST_KIT_REFERENCE.matcher(ContractSupport.translateUnicodeEscapes(content).getText()).find();
	}

	@Test
	void everyDetectionBelongsToADeclaredRule() {
		for (MemberBan ban : MEMBER_BANS)
			Assertions.assertTrue(RULES_BY_ID.containsKey(ban.ruleId), ban::alternativeId);
		for (SupertypeBan ban : SUPERTYPE_BANS)
			Assertions.assertTrue(RULES_BY_ID.containsKey(ban.ruleId), ban::alternativeId);
	}

	@Test
	void repositoryNeverReferencesTheCompromisedSamlTestIdp() throws IOException {
		ContractSupport.assertNoViolations("Banned hostname found (plan 14.4: treat that public SAML test IdP as "
				+ "compromised; use the scripted IdP instead)", findBannedHostnames(ContractSupport.repositoryRoot()));
	}

	@Test
	void javaSourcesCarryTheLicenseHeader() throws IOException {
		Path root = ContractSupport.repositoryRoot();
		List<String> violations = new ArrayList<>();
		violations.addAll(findMissingLicenseHeaders(root.resolve("src/main/java")));
		violations.addAll(findMissingLicenseHeaders(root.resolve("src/test/java")));
		violations.addAll(findMissingLicenseHeaders(root.resolve("testkit/src")));
		violations.addAll(findMissingLicenseHeaders(root.resolve("testkit/consumer/src")));
		ContractSupport.assertNoViolations("Java sources without the Revetware Apache-2.0 header", violations);
	}

	@Test
	void jarLegalFilesMatchTheRepository() throws IOException {
		Path root = ContractSupport.repositoryRoot();
		Path metaInf = root.resolve("src/main/resources/META-INF");

		Assertions.assertArrayEquals(Files.readAllBytes(root.resolve("LICENSE")),
				Files.readAllBytes(metaInf.resolve("LICENSE")),
				"src/main/resources/META-INF/LICENSE must be a byte-for-byte copy of LICENSE");

		String jarNotice = Files.readString(metaInf.resolve("NOTICE"), StandardCharsets.UTF_8);
		Assertions.assertTrue(jarNotice.startsWith(JAR_NOTICE_HEADER),
				"src/main/resources/META-INF/NOTICE must start with the Revetsec copyright header");
		Assertions.assertTrue(jarNotice.contains("Spring Security 6.5.11"), "JAR NOTICE must attribute vendored BCrypt");
		Assertions.assertTrue(jarNotice.contains("Argon2 reference implementation"),
				"JAR NOTICE must attribute the Argon2 translation");

		Path repositoryNotice = root.resolve("NOTICE");
		Assertions.assertTrue(Files.isRegularFile(repositoryNotice), "The repository has no NOTICE file");
		String notice = Files.readString(repositoryNotice, StandardCharsets.UTF_8).replace("\r\n", "\n");
		Assertions.assertTrue(notice.startsWith(JAR_NOTICE_HEADER),
				"NOTICE must begin with the same Revetsec copyright header as the JAR NOTICE");
		Assertions.assertTrue(notice.contains("Spring Security 6.5.11"), "Repository NOTICE must attribute vendored BCrypt");
		Assertions.assertTrue(notice.contains("Argon2 reference implementation"),
				"Repository NOTICE must attribute the Argon2 translation");
	}

	/**
	 * Applies every source-policy check to the Java files under {@code sourceRoot}, with
	 * {@link #MUTABLE_STATIC_ALLOWLIST}.
	 */
	static @NonNull List<@NonNull String> findViolations(@NonNull Path sourceRoot) throws IOException {
		return findViolations(sourceRoot, MUTABLE_STATIC_ALLOWLIST);
	}

	/**
	 * {@link #findViolations(Path)} with {@code mutableStaticAllowlist} in place of {@link #MUTABLE_STATIC_ALLOWLIST},
	 * so {@link ContractMetaTests} can exercise rows against the fixtures. Each detection message is
	 * {@code <rule> <path>:<line>: <reason>}, one per rule and line, sorted by path, line and rule;
	 * {@code mutable-static} names every reported field on the line before the reason, in source order and separated
	 * by {@code ", "}. A message for each malformed, repeated or stale allowlist row follows, in row order.
	 */
	static @NonNull List<@NonNull String> findViolations(@NonNull Path sourceRoot, @NonNull List<@NonNull List<@NonNull String>> mutableStaticAllowlist)
			throws IOException {
		List<Detection> detections = findUnfilteredDetections(sourceRoot);
		Map<String, Detection> byKey = new LinkedHashMap<>();
		Map<String, Set<String>> subjectsByKey = new LinkedHashMap<>();
		for (Detection detection : withoutAllowlisted(detections, mutableStaticAllowlist)) {
			byKey.putIfAbsent(detection.getKey(), detection);
			if (!detection.subject.isEmpty())
				subjectsByKey.computeIfAbsent(detection.getKey(), key -> new LinkedHashSet<>()).add(detection.subject);
		}
		List<String> violations = new ArrayList<>(byKey.values().stream()
				.sorted(Comparator.comparing((Detection detection) -> detection.path)
						.thenComparingInt(detection -> detection.line)
						.thenComparing(detection -> detection.ruleId))
				.map(detection -> detection.getMessage(subjectsByKey.getOrDefault(detection.getKey(), Set.of())))
				.toList());
		violations.addAll(findMutableStaticAllowlistProblems(mutableStaticAllowlist, detections));
		return List.copyOf(violations);
	}

	/**
	 * Every allowlist row that is malformed, repeats an earlier row, or names no field that {@code mutable-static}
	 * reports in {@code detections} (a misspelled class, such as the canonical {@code Outer.Nested}, a renamed or
	 * removed field, or one that is no longer mutable).
	 */
	private static @NonNull List<@NonNull String> findMutableStaticAllowlistProblems(@NonNull List<@NonNull List<@NonNull String>> allowlist,
			@NonNull List<@NonNull Detection> detections) {
		Set<String> reportedFields = detections.stream()
				.filter(detection -> detection.ruleId.equals(MUTABLE_STATIC))
				.map(detection -> detection.subject)
				.collect(Collectors.toUnmodifiableSet());
		List<String> problems = new ArrayList<>();
		Set<String> seen = new HashSet<>();
		for (int index = 0; index < allowlist.size(); ++index) {
			List<String> row = allowlist.get(index);
			if (!isWellFormedAllowlistRow(row)) {
				problems.add(MUTABLE_STATIC + " " + MUTABLE_STATIC_ALLOWLIST_NAME + " row " + (index + 1) + ": malformed "
						+ "row; expected {\"<binary class name>\", \"<field name>\", \"<why it is safe>\"}, with no blank "
						+ "value and no surrounding whitespace");
				continue;
			}
			String field = allowlistedField(row);
			String entry = MUTABLE_STATIC + " " + MUTABLE_STATIC_ALLOWLIST_NAME + " entry \"" + field + "\": ";
			if (!seen.add(field))
				problems.add(entry + "duplicate entry; list each field once");
			else if (!reportedFields.contains(field))
				problems.add(entry + "stale or misspelled entry; name a field that " + MUTABLE_STATIC + " reports, by "
						+ "the binary name of its class (Outer$Nested, as violation messages print it) and its name");
		}
		return List.copyOf(problems);
	}

	private static boolean isWellFormedAllowlistRow(@NonNull List<@NonNull String> row) {
		return row.size() == 3 && row.stream().noneMatch(value -> value.isBlank() || !value.strip().equals(value));
	}

	private static @NonNull String allowlistedField(@NonNull List<@NonNull String> row) {
		return row.get(0) + "#" + row.get(1);
	}

	/**
	 * {@code detections} without the {@code mutable-static} ones for fields that a well-formed row of
	 * {@code allowlist} names. A malformed row exempts nothing.
	 */
	private static @NonNull List<@NonNull Detection> withoutAllowlisted(@NonNull List<@NonNull Detection> detections, @NonNull List<@NonNull List<@NonNull String>> allowlist) {
		Set<String> allowlisted = allowlist.stream()
				.filter(SourcePolicyTests::isWellFormedAllowlistRow)
				.map(SourcePolicyTests::allowlistedField)
				.collect(Collectors.toUnmodifiableSet());
		return detections.stream()
				.filter(detection -> !(detection.ruleId.equals(MUTABLE_STATIC)
						&& allowlisted.contains(detection.subject)))
				.toList();
	}

	private static @NonNull Rule rule(@NonNull String ruleId) {
		@Nullable Rule rule = RULES_BY_ID.get(ruleId);
		if (rule == null)
			throw new IllegalStateException("Unknown source-policy rule " + ruleId);
		return rule;
	}

	/**
	 * Every alternative ID a detection can carry: each regular expression, each table entry, and the special checks.
	 */
	static @NonNull List<@NonNull String> alternativeIds() {
		List<String> alternativeIds = new ArrayList<>();
		for (Rule rule : MAIN_SOURCE_RULES)
			for (int index = 0; index < rule.alternatives.size(); ++index)
				alternativeIds.add(rule.alternativeId(index));
		MEMBER_BANS.forEach(ban -> alternativeIds.add(ban.alternativeId()));
		SUPERTYPE_BANS.forEach(ban -> alternativeIds.add(ban.alternativeId()));
		alternativeIds.addAll(List.of(SYNCHRONIZED_METHOD_ALTERNATIVE, SYNCHRONIZED_STATEMENT_ALTERNATIVE,
				PACKAGE_PATH_MISMATCH_ALTERNATIVE, MARKDOWN_DOC_COMMENT_ALTERNATIVE,
				MUTABLE_STATIC_NON_FINAL_ALTERNATIVE, MUTABLE_STATIC_ARRAY_ALTERNATIVE, MUTABLE_STATIC_ATOMIC_ALTERNATIVE,
				MUTABLE_STATIC_STRING_BUILDER_ALTERNATIVE, MUTABLE_STATIC_COLLECTION_ALTERNATIVE,
				PROVIDED_ANNOTATION_WITH_ELEMENT_ALTERNATIVE, P1363_SIGNATURE_NAME_ALTERNATIVE,
				JCA_PROVIDER_OBJECT_ALTERNATIVE, JCA_PROVIDER_NAME_ALTERNATIVE, FOR_TESTS_CALL_ALTERNATIVE,
				ML_DSA_ENGINE_NAME_ALTERNATIVE));
		return List.copyOf(alternativeIds);
	}

	/**
	 * Returns whether {@code constant} names ML-DSA to the JCA as {@code ml-dsa-engine-name} sees it: its upper-case
	 * form ({@link Locale#ROOT}, as the JCA folds names) without {@code -} and {@code _} is the family name or a
	 * parameter set's, or that form is a parameter set's OID, with or without the JCA's {@code OID.} prefix.
	 */
	static boolean isMlDsaEngineName(@NonNull String constant) {
		String upper = constant.toUpperCase(Locale.ROOT);
		String oid = upper.startsWith(JCA_OID_PREFIX) ? upper.substring(JCA_OID_PREFIX.length()) : upper;
		return ML_DSA_ENGINE_NAMES.contains(upper.replace("-", "").replace("_", "")) || ML_DSA_OIDS.contains(oid);
	}

	/**
	 * Every raw finding under {@code sourceRoot}, with the alternative that produced it, except {@code mutable-static}
	 * findings for fields that {@code mutableStaticAllowlist} exempts. A line can be found by more than one
	 * alternative; {@link #findViolations(Path, List)} reports it once.
	 */
	static @NonNull List<@NonNull Detection> findDetections(@NonNull Path sourceRoot, @NonNull List<@NonNull List<@NonNull String>> mutableStaticAllowlist)
			throws IOException {
		return withoutAllowlisted(findUnfilteredDetections(sourceRoot), mutableStaticAllowlist);
	}

	private static @NonNull List<@NonNull Detection> findUnfilteredDetections(@NonNull Path sourceRoot) throws IOException {
		List<Path> sources = ContractSupport.javaSources(sourceRoot);
		if (sources.isEmpty())
			return List.of();

		List<Detection> detections = new ArrayList<>();
		for (Path file : sources) {
			String relativePath = ContractSupport.relativePath(sourceRoot, file);
			if (relativePath.equals(VENDORED_BCRYPT))
				continue;
			ContractSupport.TranslatedSource translated = ContractSupport.translateUnicodeEscapes(
					Files.readString(file, StandardCharsets.UTF_8));
			List<Integer> lineCommentStarts = new ArrayList<>();
			String code = ContractSupport.stripCommentsAndStrings(translated, lineCommentStarts::add);

			// javac 23 and later read every line comment that starts with /// as a Markdown doc comment, whatever
			// precedes it on the line and however many slashes follow; javac 17 and 21 ignore it.
			String text = translated.getText();
			if (rule(MARKDOWN_DOC_COMMENT).appliesTo.test(relativePath))
				for (int start : lineCommentStarts)
					if (text.startsWith("///", start))
						detections.add(new Detection(MARKDOWN_DOC_COMMENT, relativePath,
								ContractSupport.lineNumber(text, start), MARKDOWN_DOC_COMMENT_ALTERNATIVE));

			for (Rule rule : MAIN_SOURCE_RULES) {
				if (!rule.appliesTo.test(relativePath))
					continue;
				for (int index = 0; index < rule.patterns.size(); ++index) {
					Matcher matcher = rule.patterns.get(index).matcher(code);
					while (matcher.find())
						detections.add(new Detection(rule.id, relativePath,
								ContractSupport.lineNumber(code, matcher.start()), rule.alternativeId(index)));
				}
			}
		}

		detections.addAll(ContractSupport.analyze(sourceRoot, SourcePolicyTests::findAttributedDetections));
		return List.copyOf(detections);
	}

	/**
	 * The javac-attributed checks: {@code synchronized}, {@link #MEMBER_BANS}, {@link #SUPERTYPE_BANS},
	 * {@code mutable-static}, {@code provided-annotation-with-element}, {@code p1363-signature-name},
	 * {@code jca-provider-argument}, {@code for-tests-call}, the string constants of {@code ml-dsa-engine-name} and the
	 * package location of each file.
	 */
	private static @NonNull List<@NonNull Detection> findAttributedDetections(@NonNull SourceAnalysis analysis) {
		List<Detection> detections = new ArrayList<>();
		Map<MemberBan, TypeElement> memberBanOwners = new LinkedHashMap<>();
		for (MemberBan ban : MEMBER_BANS)
			memberBanOwners.put(ban, ownerType(analysis, ban.owner));
		Map<SupertypeBan, TypeElement> supertypeBanOwners = new LinkedHashMap<>();
		for (SupertypeBan ban : SUPERTYPE_BANS)
			supertypeBanOwners.put(ban, ownerType(analysis, ban.owner));
		MutableStaticCheck mutableStaticCheck = new MutableStaticCheck(analysis);
		TypeElement provider = ownerType(analysis, JCA_PROVIDER);
		TypeElement string = ownerType(analysis, "java.lang.String");
		SourcePositions positions = analysis.getTrees().getSourcePositions();

		for (CompilationUnitTree compilationUnit : analysis.getCompilationUnits()) {
			String relativePath = analysis.relativePath(compilationUnit);
			if (relativePath.equals(VENDORED_BCRYPT))
				continue;
			boolean exportedPackage = ContractSupport.EXPORTED_PACKAGES.contains(
					ContractSupport.packageName(compilationUnit));
			boolean providerScope = rule(JCA_PROVIDER_ARGUMENT).appliesTo.test(relativePath);

			String packagePath = ContractSupport.packageName(compilationUnit).replace('.', '/');
			int lastSlash = relativePath.lastIndexOf('/');
			String directory = lastSlash < 0 ? "" : relativePath.substring(0, lastSlash);
			if (!directory.equals(packagePath)) {
				@Nullable Tree packageTree = compilationUnit.getPackage();
				int line = packageTree == null ? 1 : analysis.lineNumber(compilationUnit,
						positions.getStartPosition(compilationUnit, packageTree));
				detections.add(new Detection(PACKAGE_PATH_MISMATCH, relativePath, line,
						PACKAGE_PATH_MISMATCH_ALTERNATIVE));
			}

			new TreePathScanner<Void, Void>() {
				@Override
				public @Nullable Void visitClass(@NonNull ClassTree node, @Nullable Void unused) {
					@Nullable Element element = analysis.getTrees().getElement(getCurrentPath());
					if (element instanceof TypeElement type && type.getNestingKind() != NestingKind.ANONYMOUS)
						for (Map.Entry<SupertypeBan, TypeElement> ban : supertypeBanOwners.entrySet())
							if (analysis.isSubtype(type, ban.getValue()))
								detect(ban.getKey().ruleId, node, ban.getKey().alternativeId());
					return super.visitClass(node, null);
				}

				@Override
				public @Nullable Void visitMethod(@NonNull MethodTree node, @Nullable Void unused) {
					if (node.getModifiers().getFlags().contains(Modifier.SYNCHRONIZED))
						detect(SYNCHRONIZED, node, SYNCHRONIZED_METHOD_ALTERNATIVE);
					return super.visitMethod(node, null);
				}

				@Override
				public @Nullable Void visitSynchronized(@NonNull SynchronizedTree node, @Nullable Void unused) {
					detect(SYNCHRONIZED, node, SYNCHRONIZED_STATEMENT_ALTERNATIVE);
					return super.visitSynchronized(node, null);
				}

				@Override
				public @Nullable Void visitMethodInvocation(@NonNull MethodInvocationTree node, @Nullable Void unused) {
					// javac's generated default constructors call super() without source; the class check covers them.
					if (isWritten(node)) {
						ExpressionTree methodSelect = node.getMethodSelect();
						long position = positions.getStartPosition(compilationUnit, methodSelect);
						if (methodSelect instanceof MemberSelectTree memberSelect)
							position = Math.max(position, positions.getEndPosition(compilationUnit, memberSelect)
									- memberSelect.getIdentifier().length());
						checkMember(analysis.getTrees().getElement(new TreePath(getCurrentPath(), methodSelect)),
								position);
					}
					return super.visitMethodInvocation(node, null);
				}

				@Override
				public @Nullable Void visitNewClass(@NonNull NewClassTree node, @Nullable Void unused) {
					if (isWritten(node))
						checkMember(analysis.getTrees().getElement(getCurrentPath()),
								positions.getStartPosition(compilationUnit, node));
					return super.visitNewClass(node, null);
				}

				@Override
				public @Nullable Void visitMemberReference(@NonNull MemberReferenceTree node, @Nullable Void unused) {
					if (isWritten(node))
						checkMember(analysis.getTrees().getElement(getCurrentPath()),
								positions.getStartPosition(compilationUnit, node));
					return super.visitMemberReference(node, null);
				}

				@Override
				public @Nullable Void visitVariable(@NonNull VariableTree node, @Nullable Void unused) {
					// Interface constants are implicitly static and final: the element's modifiers include both, and
					// the tree's do not.
					if (analysis.getTrees().getElement(getCurrentPath()) instanceof VariableElement field
							&& field.getKind() == ElementKind.FIELD && field.getModifiers().contains(Modifier.STATIC)
							&& field.getEnclosingElement() instanceof TypeElement declaringType) {
						String subject = analysis.getElements().getBinaryName(declaringType) + "#"
								+ field.getSimpleName();
						// The end of the type is on the line of the field's name, past any annotation lines.
						long position = positions.getEndPosition(compilationUnit, node.getType());
						if (position < 0)
							position = positions.getStartPosition(compilationUnit, node);
						for (String alternativeId : mutableStaticCheck.alternativeIds(field, getCurrentPath()))
							detect(MUTABLE_STATIC, position, alternativeId, subject);
					}
					return super.visitVariable(node, null);
				}

				@Override
				public @Nullable Void visitAnnotation(@NonNull AnnotationTree node, @Nullable Void unused) {
					if (exportedPackage && analysis.getTrees().getElement(new TreePath(getCurrentPath(),
							node.getAnnotationType())) instanceof TypeElement annotationType
							&& isProvidedScope(annotationType, analysis)
							&& !ElementFilter.methodsIn(annotationType.getEnclosedElements()).isEmpty())
						detect(PROVIDED_ANNOTATION_WITH_ELEMENT, node, PROVIDED_ANNOTATION_WITH_ELEMENT_ALTERNATIVE);
					return super.visitAnnotation(node, null);
				}

				// A literal that is an operand of a string concatenation is checked with its run, in visitBinary.
				@Override
				public @Nullable Void visitLiteral(@NonNull LiteralTree node, @Nullable Void unused) {
					if (node.getValue() instanceof String value
							&& !isConcatenationOperand(getCurrentPath(), analysis, string))
						checkStringConstant(value, node);
					return super.visitLiteral(node, null);
				}

				// A string concatenation is checked once, from its outermost +, one run of constant operands at a
				// time; the scan still descends into it, for the literals in method calls and other operands.
				@Override
				public @Nullable Void visitBinary(@NonNull BinaryTree node, @Nullable Void unused) {
					TreePath path = getCurrentPath();
					if (isStringConcatenation(path, analysis, string)
							&& !isConcatenationOperand(path, analysis, string))
						for (Map.Entry<Tree, String> run : constantRuns(path, analysis, string))
							checkStringConstant(run.getValue(), run.getKey());
					return super.visitBinary(node, null);
				}

				// p1363-signature-name everywhere, and ml-dsa-engine-name outside the files that define the names.
				private void checkStringConstant(@NonNull String constant, @NonNull Tree node) {
					if (constant.toUpperCase(Locale.ROOT).contains(P1363_SIGNATURE_SUFFIX))
						detect(P1363_SIGNATURE_NAME, node, P1363_SIGNATURE_NAME_ALTERNATIVE);
					if (!ML_DSA_NAME_FILES.contains(relativePath) && isMlDsaEngineName(constant))
						detect(ML_DSA_ENGINE_NAME, node, ML_DSA_ENGINE_NAME_ALTERNATIVE);
				}

				private boolean isWritten(@NonNull Tree node) {
					return positions.getEndPosition(compilationUnit, node) >= 0;
				}

				private void checkMember(@Nullable Element element, long position) {
					if (!(element instanceof ExecutableElement executable)
							|| !(executable.getEnclosingElement() instanceof TypeElement declaringType))
						return;
					String name = executable.getSimpleName().toString();
					int parameters = executable.getParameters().size();
					for (Map.Entry<MemberBan, TypeElement> entry : memberBanOwners.entrySet()) {
						MemberBan ban = entry.getKey();
						if (ban.names.matcher(name).matches() && parameters >= ban.minimumParameters
								&& parameters <= ban.maximumParameters
								&& analysis.isSubtype(declaringType, entry.getValue()))
							detect(ban.ruleId, position, ban.alternativeId());
					}

					if (name.endsWith(FOR_TESTS_SUFFIX) && !isDeclaredIn(executable, compilationUnit, analysis))
						detect(FOR_TESTS_CALL, position, FOR_TESTS_CALL_ALTERNATIVE);

					// Only where the rule applies: the name check walks the target class's members.
					if (!providerScope)
						return;
					if (executable.getParameters().stream().anyMatch(parameter ->
							isSubtype(parameter.asType(), provider, analysis)))
						detect(JCA_PROVIDER_ARGUMENT, position, JCA_PROVIDER_OBJECT_ALTERNATIVE);
					else if (takesProviderName(executable, declaringType, provider, string, analysis))
						detect(JCA_PROVIDER_ARGUMENT, position, JCA_PROVIDER_NAME_ALTERNATIVE);
				}

				private void detect(@NonNull String ruleId, @NonNull Tree node, @NonNull String alternativeId) {
					detect(ruleId, positions.getStartPosition(compilationUnit, node), alternativeId);
				}

				private void detect(@NonNull String ruleId, long position, @NonNull String alternativeId) {
					detect(ruleId, position, alternativeId, "");
				}

				private void detect(@NonNull String ruleId, long position, @NonNull String alternativeId, @NonNull String subject) {
					@Nullable Rule rule = RULES_BY_ID.get(ruleId);
					if (rule != null && rule.appliesTo.test(relativePath))
						detections.add(new Detection(ruleId, relativePath,
								analysis.lineNumber(compilationUnit, position), alternativeId, subject));
				}
			}.scan(compilationUnit, null);
		}

		return detections;
	}

	/**
	 * Classifies static fields for {@code mutable-static} (see the class documentation).
	 */
	private static final class MutableStaticCheck {
		private final SourceAnalysis analysis;
		private final List<TypeElement> stringBuilders;
		private final List<TypeElement> collections;

		private MutableStaticCheck(@NonNull SourceAnalysis analysis) {
			this.analysis = analysis;
			this.stringBuilders = List.of(ownerType(analysis, "java.lang.StringBuilder"),
					ownerType(analysis, "java.lang.StringBuffer"));
			this.collections = List.of(ownerType(analysis, "java.util.Collection"),
					ownerType(analysis, "java.util.Map"));
		}

		/**
		 * The alternatives that the static field at {@code fieldPath} matches: a non-final field matches the first
		 * alone; a final one matches each mutable kind of its declared type or of a value its initializer can take
		 * (see {@link #values(TreePath)}). A declared array, collection or map type is exempt only when the field has
		 * an initializer and each value it can take is exempt: the null literal, or an empty array or an immutable
		 * collection factory call respectively.
		 */
		@NonNull Set<@NonNull String> alternativeIds(@NonNull VariableElement field, @NonNull TreePath fieldPath) {
			if (!field.getModifiers().contains(Modifier.FINAL))
				return Set.of(MUTABLE_STATIC_NON_FINAL_ALTERNATIVE);

			List<TreePath> values = fieldPath.getLeaf() instanceof VariableTree variable
					&& variable.getInitializer() != null
					? values(new TreePath(fieldPath, variable.getInitializer()))
					: List.of();
			Set<String> alternativeIds = new LinkedHashSet<>();
			addMutableKinds(field.asType(), values, alternativeIds);
			for (TreePath value : values) {
				@Nullable TypeMirror type = this.analysis.getTrees().getTypeMirror(value);
				if (type != null)
					addMutableKinds(type, List.of(value), alternativeIds);
			}
			return Collections.unmodifiableSet(alternativeIds);
		}

		/**
		 * Adds the alternative of each mutable kind that {@code type} is to {@code alternativeIds}. An array,
		 * collection or map type is exempt when {@code values} (the values that have this type) are not empty and each
		 * one is exempt.
		 */
		private void addMutableKinds(@NonNull TypeMirror type, @NonNull List<@NonNull TreePath> values, @NonNull Set<@NonNull String> alternativeIds) {
			if (type.getKind() == TypeKind.ARRAY && !allExempt(values, MutableStaticCheck::isEmptyArray))
				alternativeIds.add(MUTABLE_STATIC_ARRAY_ALTERNATIVE);
			// The null type (a null literal) is a subtype of every reference type, and a primitive holds no shared
			// state.
			if (type.getKind() != TypeKind.DECLARED)
				return;
			if (isAtomic(type))
				alternativeIds.add(MUTABLE_STATIC_ATOMIC_ALTERNATIVE);
			if (isSubtypeOfAny(type, this.stringBuilders))
				alternativeIds.add(MUTABLE_STATIC_STRING_BUILDER_ALTERNATIVE);
			if (isSubtypeOfAny(type, this.collections) && !allExempt(values, this::isImmutableCollectionFactoryCall))
				alternativeIds.add(MUTABLE_STATIC_COLLECTION_ALTERNATIVE);
		}

		/**
		 * Returns whether there is at least one value and each one is the null literal or passes {@code exempt}.
		 */
		private static boolean allExempt(@NonNull List<@NonNull TreePath> values, @NonNull Predicate<@NonNull TreePath> exempt) {
			return !values.isEmpty() && values.stream().allMatch(value ->
					value.getLeaf().getKind() == Tree.Kind.NULL_LITERAL || exempt.test(value));
		}

		/**
		 * The values the expression at {@code initializer} can take: the expression itself without parentheses and
		 * casts, or, for a conditional or switch expression, the values of each of its branches, recursively.
		 */
		private static @NonNull List<@NonNull TreePath> values(@NonNull TreePath initializer) {
			List<TreePath> values = new ArrayList<>();
			Deque<TreePath> pending = new ArrayDeque<>(List.of(initializer));
			while (!pending.isEmpty()) {
				TreePath value = withoutParenthesesOrCasts(pending.removeFirst());
				if (value.getLeaf() instanceof ConditionalExpressionTree conditional) {
					pending.add(new TreePath(value, conditional.getTrueExpression()));
					pending.add(new TreePath(value, conditional.getFalseExpression()));
				} else if (value.getLeaf() instanceof SwitchExpressionTree) {
					pending.addAll(switchResults(value));
				} else {
					values.add(value);
				}
			}
			return List.copyOf(values);
		}

		/**
		 * The result expressions of the switch expression at {@code switchExpression}: the body of each
		 * {@code case ... ->} rule that is an expression, and the value of each {@code yield} that belongs to this
		 * switch rather than to a switch expression nested in it.
		 */
		private static @NonNull List<@NonNull TreePath> switchResults(@NonNull TreePath switchExpression) {
			List<TreePath> results = new ArrayList<>();
			new TreePathScanner<Void, Void>() {
				// Identity on purpose: descend into this switch expression only, never into one nested in it.
				@Override
				@SuppressWarnings("ReferenceEquality")
				public @Nullable Void visitSwitchExpression(@NonNull SwitchExpressionTree node, @Nullable Void unused) {
					return node == switchExpression.getLeaf() ? super.visitSwitchExpression(node, null) : null;
				}

				@Override
				public @Nullable Void visitCase(@NonNull CaseTree node, @Nullable Void unused) {
					if (node.getCaseKind() == CaseTree.CaseKind.RULE && node.getBody() instanceof ExpressionTree body) {
						results.add(new TreePath(getCurrentPath(), body));
						return null;
					}
					return super.visitCase(node, null);
				}

				@Override
				public @Nullable Void visitYield(@NonNull YieldTree node, @Nullable Void unused) {
					results.add(new TreePath(getCurrentPath(), node.getValue()));
					return null;
				}
			}.scan(switchExpression, null);
			return List.copyOf(results);
		}

		private static @NonNull TreePath withoutParenthesesOrCasts(@NonNull TreePath expression) {
			TreePath current = expression;
			while (true) {
				Tree leaf = current.getLeaf();
				if (leaf instanceof ParenthesizedTree parenthesized)
					current = new TreePath(current, parenthesized.getExpression());
				else if (leaf instanceof TypeCastTree cast)
					current = new TreePath(current, cast.getExpression());
				else
					return current;
			}
		}

		/**
		 * Returns whether {@code value} creates an array with no elements: {@code new T[0]...},
		 * {@code new T[]}<code>{}</code> or <code>{}</code>.
		 */
		private static boolean isEmptyArray(@NonNull TreePath value) {
			if (!(value.getLeaf() instanceof NewArrayTree newArray))
				return false;
			List<? extends ExpressionTree> dimensions = newArray.getDimensions();
			if (!dimensions.isEmpty())
				return dimensions.get(0) instanceof LiteralTree literal && literal.getValue() instanceof Integer length
						&& length == 0;
			@Nullable List<? extends ExpressionTree> elements = newArray.getInitializers();
			return elements != null && elements.isEmpty();
		}

		/**
		 * Returns whether {@code type} is declared in {@code java.util.concurrent.atomic}, or extends or implements a
		 * type that is.
		 */
		private boolean isAtomic(@NonNull TypeMirror type) {
			Deque<TypeMirror> pending = new ArrayDeque<>(List.of(type));
			while (!pending.isEmpty()) {
				TypeMirror current = pending.removeFirst();
				if (current instanceof DeclaredType declaredType
						&& declaredType.asElement() instanceof TypeElement element
						&& this.analysis.getElements().getPackageOf(element).getQualifiedName()
						.contentEquals(ATOMIC_PACKAGE))
					return true;
				pending.addAll(this.analysis.getTypes().directSupertypes(current));
			}
			return false;
		}

		private boolean isSubtypeOfAny(@NonNull TypeMirror type, @NonNull List<@NonNull TypeElement> supertypes) {
			return supertypes.stream().anyMatch(supertype -> this.analysis.getTypes().isSubtype(
					this.analysis.getTypes().erasure(type), this.analysis.getTypes().erasure(supertype.asType())));
		}

		/**
		 * Returns whether {@code value} calls {@code List}, {@code Set} or {@code Map} {@code .of},
		 * {@code .ofEntries} or {@code .copyOf}, resolved by javac, so a look-alike class does not qualify.
		 */
		private boolean isImmutableCollectionFactoryCall(@NonNull TreePath value) {
			if (!(value.getLeaf() instanceof MethodInvocationTree invocation))
				return false;
			@Nullable Element method = this.analysis.getTrees().getElement(
					new TreePath(value, invocation.getMethodSelect()));
			return method instanceof ExecutableElement executable && executable.getModifiers().contains(Modifier.STATIC)
					&& IMMUTABLE_COLLECTION_FACTORIES.contains(executable.getSimpleName().toString())
					&& executable.getEnclosingElement() instanceof TypeElement owner
					&& IMMUTABLE_COLLECTION_OWNERS.contains(owner.getQualifiedName().toString());
		}
	}

	/**
	 * Returns whether {@code annotationType} comes from a provided-scope JAR: it is on the analysis class path, so
	 * neither in the analyzed sources nor in a JDK module ({@link ContractSupport#analyze} puts only the JSpecify, jsr305
	 * and Error Prone annotation JARs there).
	 */
	private static boolean isProvidedScope(@NonNull TypeElement annotationType, @NonNull SourceAnalysis analysis) {
		@Nullable ModuleElement module = analysis.getElements().getModuleOf(annotationType);
		return module != null && module.isUnnamed() && !analysis.isAnalyzed(annotationType);
	}

	private static boolean isSubtype(@NonNull TypeMirror type, @NonNull TypeElement supertype, @NonNull SourceAnalysis analysis) {
		return analysis.getTypes().isSubtype(analysis.getTypes().erasure(type),
				analysis.getTypes().erasure(supertype.asType()));
	}

	/**
	 * Returns whether {@code element} is declared in {@code compilationUnit}, the file being checked. A member of the
	 * JDK or of a class-path JAR is declared in no analyzed file, so it is never declared in the calling one.
	 */
	private static boolean isDeclaredIn(@NonNull Element element, @NonNull CompilationUnitTree compilationUnit, @NonNull SourceAnalysis analysis) {
		@Nullable TreePath path = analysis.getTrees().getPath(element);
		return path != null && path.getCompilationUnit().equals(compilationUnit);
	}

	/**
	 * Returns whether {@code executable} takes a JCA provider's name ({@code jca-provider-argument}): a {@code String}
	 * parameter at a position where an overload of the same name and arity, declared in or inherited by
	 * {@code declaringType} (a constructor of that class, for a constructor), takes a {@code java.security.Provider}.
	 * The JCA pairs its provider-name parameters with such an overload, apart from the three that {@link #MEMBER_BANS}
	 * lists, so no list of method names or packages is needed; a {@code String} it never pairs with a provider (an
	 * algorithm, a mechanism type) is not a provider's name.
	 */
	private static boolean takesProviderName(@NonNull ExecutableElement executable, @NonNull TypeElement declaringType,
			@NonNull TypeElement provider, @NonNull TypeElement string, @NonNull SourceAnalysis analysis) {
		List<? extends VariableElement> parameters = executable.getParameters();
		if (parameters.stream().noneMatch(parameter -> isSubtype(parameter.asType(), string, analysis)))
			return false;
		List<ExecutableElement> overloads = executable.getKind() == ElementKind.CONSTRUCTOR
				? ElementFilter.constructorsIn(declaringType.getEnclosedElements())
				: ElementFilter.methodsIn(analysis.getElements().getAllMembers(declaringType));
		for (ExecutableElement overload : overloads) {
			if (!overload.getSimpleName().contentEquals(executable.getSimpleName())
					|| overload.getParameters().size() != parameters.size())
				continue;
			for (int index = 0; index < parameters.size(); ++index)
				if (isSubtype(parameters.get(index).asType(), string, analysis)
						&& isSubtype(overload.getParameters().get(index).asType(), provider, analysis))
					return true;
		}
		return false;
	}

	/**
	 * Returns whether the expression at {@code expression} is a string concatenation: a {@code +} whose type is
	 * {@code String}. Numeric addition, such as the {@code 1 + 2} in {@code 1 + 2 + "x"}, is not.
	 */
	private static boolean isStringConcatenation(@NonNull TreePath expression, @NonNull SourceAnalysis analysis, @NonNull TypeElement string) {
		if (expression.getLeaf().getKind() != Tree.Kind.PLUS)
			return false;
		@Nullable TypeMirror type = analysis.getTrees().getTypeMirror(expression);
		return type != null && isSubtype(type, string, analysis);
	}

	/**
	 * Returns whether the expression at {@code expression}, inside any parentheses, is an operand of a string
	 * concatenation.
	 */
	private static boolean isConcatenationOperand(@NonNull TreePath expression, @NonNull SourceAnalysis analysis, @NonNull TypeElement string) {
		@Nullable TreePath parent = expression.getParentPath();
		while (parent != null && parent.getLeaf() instanceof ParenthesizedTree)
			parent = parent.getParentPath();
		return parent != null && isStringConcatenation(parent, analysis, string);
	}

	/**
	 * The runs of consecutive constant operands of the string concatenation at {@code concatenation}, each as the
	 * operand that starts it and the run's text. The operands are flattened left to right through nested
	 * concatenations, parenthesized or not, because a concatenation's text does not depend on how it is grouped:
	 * {@code (a + "b") + "c"} and {@code a + ("b" + "c")} both hold the run {@code "bc"}. An operand that is not a
	 * literal or a constant variable (a variable, a call, a numeric subexpression) ends a run.
	 */
	private static @NonNull List<Map.@NonNull Entry<@NonNull Tree, @NonNull String>> constantRuns(@NonNull TreePath concatenation, @NonNull SourceAnalysis analysis,
			@NonNull TypeElement string) {
		List<TreePath> operands = new ArrayList<>();
		collectConcatenationOperands(concatenation, analysis, string, operands);
		List<Map.Entry<Tree, String>> runs = new ArrayList<>();
		@Nullable Tree runStart = null;
		StringBuilder runText = new StringBuilder();
		for (TreePath operand : operands) {
			@Nullable String constant = constantOperand(operand, analysis);
			if (constant == null) {
				if (runStart != null)
					runs.add(Map.entry(runStart, runText.toString()));
				runStart = null;
				runText.setLength(0);
				continue;
			}
			if (runStart == null)
				runStart = operand.getLeaf();
			runText.append(constant);
		}
		if (runStart != null)
			runs.add(Map.entry(runStart, runText.toString()));
		return List.copyOf(runs);
	}

	private static void collectConcatenationOperands(@NonNull TreePath expression, @NonNull SourceAnalysis analysis, @NonNull TypeElement string,
			@NonNull List<@NonNull TreePath> operands) {
		TreePath current = expression;
		while (current.getLeaf() instanceof ParenthesizedTree parenthesized)
			current = new TreePath(current, parenthesized.getExpression());
		if (current.getLeaf() instanceof BinaryTree binary && isStringConcatenation(current, analysis, string)) {
			collectConcatenationOperands(new TreePath(current, binary.getLeftOperand()), analysis, string, operands);
			collectConcatenationOperands(new TreePath(current, binary.getRightOperand()), analysis, string, operands);
		} else {
			operands.add(current);
		}
	}

	/**
	 * The text that the concatenation operand at {@code operand} contributes, if it is a literal (of any type,
	 * {@code null} included) or a constant variable; otherwise {@code null}. A numeric subexpression such as
	 * {@code (1000 + 363)} is not folded.
	 */
	private static @Nullable String constantOperand(@NonNull TreePath operand, @NonNull SourceAnalysis analysis) {
		Tree leaf = operand.getLeaf();
		if (leaf instanceof LiteralTree literal)
			return String.valueOf(literal.getValue());
		if (leaf instanceof IdentifierTree || leaf instanceof MemberSelectTree) {
			@Nullable Element element = analysis.getTrees().getElement(operand);
			if (element instanceof VariableElement variable && variable.getConstantValue() != null)
				return String.valueOf(variable.getConstantValue());
		}
		return null;
	}

	private static @NonNull TypeElement ownerType(@NonNull SourceAnalysis analysis, @NonNull String qualifiedName) {
		@Nullable TypeElement owner = analysis.getElements().getTypeElement(qualifiedName);
		if (owner == null)
			throw new IllegalStateException("A source-policy ban names " + qualifiedName
					+ ", which javac cannot resolve");
		return owner;
	}

	/**
	 * Scans every file in the repository (see {@link ContractSupport#repositoryFiles(Path)}) for the hostname of the
	 * compromised public SAML test IdP. Text files are searched directly and inside their PEM and XML-signature
	 * base64 blocks, and report {@code path:line}. Binary files (any NUL byte) are searched as Latin-1 bytes, which
	 * finds ASCII inside DER or other binary data, and again with NUL bytes removed, which finds ASCII text encoded
	 * as UTF-16; they report the path alone.
	 */
	static @NonNull List<@NonNull String> findBannedHostnames(@NonNull Path repositoryRoot) throws IOException {
		List<String> violations = new ArrayList<>();
		for (Path file : ContractSupport.repositoryFiles(repositoryRoot)) {
			String relativePath = ContractSupport.relativePath(repositoryRoot, file);
			byte[] bytes = Files.readAllBytes(file);
			String content = new String(bytes, StandardCharsets.ISO_8859_1);

			if (!ContractSupport.isProbablyText(bytes)) {
				if (BANNED_HOSTNAME.matcher(content).find() || BANNED_HOSTNAME.matcher(withoutNulBytes(bytes)).find())
					violations.add(relativePath + " (binary)");
				continue;
			}

			Matcher matcher = BANNED_HOSTNAME.matcher(content);
			while (matcher.find())
				violations.add(relativePath + ":" + ContractSupport.lineNumber(content, matcher.start()));

			Matcher blocks = BASE64_BLOCK.matcher(content);
			while (blocks.find()) {
				String body = blocks.group(1) != null ? blocks.group(1) : blocks.group(2);
				if (body != null && containsBannedHostname(decodeBase64(body)))
					violations.add(relativePath + ":" + ContractSupport.lineNumber(content, blocks.start())
							+ " (base64 block)");
			}
		}
		return List.copyOf(violations);
	}

	private static @NonNull String withoutNulBytes(byte @NonNull [] bytes) {
		ByteArrayOutputStream outputStream = new ByteArrayOutputStream(bytes.length);
		for (byte value : bytes)
			if (value != 0)
				outputStream.write(value);
		return new String(outputStream.toByteArray(), StandardCharsets.ISO_8859_1);
	}

	private static byte @NonNull [] decodeBase64(@NonNull String body) {
		try {
			return Base64.getDecoder().decode(body.replaceAll("\\s+", ""));
		} catch (IllegalArgumentException e) {
			return new byte[0];
		}
	}

	private static boolean containsBannedHostname(byte @NonNull [] bytes) {
		return BANNED_HOSTNAME.matcher(new String(bytes, StandardCharsets.ISO_8859_1)).find()
				|| BANNED_HOSTNAME.matcher(withoutNulBytes(bytes)).find();
	}

	/**
	 * Returns the Java files under {@code sourceRoot} that do not begin with {@link ContractSupport#LICENSE_HEADER}.
	 */
	static @NonNull List<@NonNull String> findMissingLicenseHeaders(@NonNull Path sourceRoot) throws IOException {
		List<String> violations = new ArrayList<>();
		for (Path file : ContractSupport.javaSources(sourceRoot)) {
			String content = Files.readString(file, StandardCharsets.UTF_8).replace("\r\n", "\n");
			if (ContractSupport.relativePath(sourceRoot, file).equals(VENDORED_BCRYPT))
				continue;
			// The copied Soklet implementation retains its upstream copyright years.
			boolean sokletHeader = ContractSupport.relativePath(sourceRoot, file)
					.equals("com/revetsec/internal/ConcurrentLruMap.java")
					&& content.startsWith(ContractSupport.LICENSE_HEADER.replace(
							"Copyright 2026 Revetware LLC.", "Copyright 2022-2026 Revetware LLC."));
			if (!content.startsWith(ContractSupport.LICENSE_HEADER) && !sokletHeader)
				violations.add(ContractSupport.relativePath(sourceRoot, file));
		}
		return List.copyOf(violations);
	}

	/**
	 * Visible for {@link ContractMetaTests}: the alternative IDs grouped by violation key.
	 */
	static @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> alternativeIdsByKey(@NonNull List<@NonNull Detection> detections) {
		return detections.stream().collect(Collectors.groupingBy(Detection::getKey, LinkedHashMap::new,
				Collectors.mapping(Detection::getAlternativeId,
						Collectors.collectingAndThen(Collectors.toList(), ids -> ids.stream().distinct().sorted()
								.toList()))));
	}

	/**
	 * Visible for {@link ContractMetaTests}: rule IDs in declaration order.
	 */
	static @NonNull List<@NonNull String> ruleIds() {
		return MAIN_SOURCE_RULES.stream().map(Rule::getId).toList();
	}
}
