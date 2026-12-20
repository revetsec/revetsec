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

/**
 * Shared test infrastructure (M1 and M2 plans, "Test helpers"; plan 14.1 as amended by A-2).
 * <p>
 * <strong>Test code only.</strong> Nothing here is compiled into the Revetsec JAR. The helpers are public so tests in
 * every Revetsec package can use them, and their names carry no {@code Tests} suffix, so Surefire never runs them as
 * test classes:
 * <ul>
 *   <li>{@link com.revetsec.testing.TestTls}: SSL contexts and an {@code HttpClient} built from the TEST ONLY PKI in
 *   {@code src/test/resources/tls/};</li>
 *   <li>{@link com.revetsec.testing.TestHttpsServer}: a JDK {@code HttpsServer} with per-path scripts (key-set
 *   responses, sequences, cycles, held responses and a tarpit among them), hit counters and a request recorder;</li>
 *   <li>{@link com.revetsec.testing.RawTlsServer}: a TLS server that writes exact bytes and reports whether the
 *   client closed each connection;</li>
 *   <li>{@link com.revetsec.testing.TestClock}: a settable, thread-safe, monotonic {@link java.time.Clock};</li>
 *   <li>{@link com.revetsec.testing.RewindableClock}: a thread-safe {@link java.time.Clock} that can also move
 *   backward;</li>
 *   <li>{@link com.revetsec.testing.ChildJvm}: runs a main class in a child JVM and captures its output;</li>
 *   <li>{@link com.revetsec.testing.Sentinels}: sentinel secrets, sentinel JWTs, and a walker that looks for them,
 *   plain or base64- or hex-encoded, in renderings;</li>
 *   <li>{@link com.revetsec.testing.RecordingObserver}: a proxy that records every observer hook call;</li>
 *   <li>{@link com.revetsec.testing.TestJws}: compact JWS and JWT strings signed with the JDK's own engines, and
 *   their hostile variants;</li>
 *   <li>{@link com.revetsec.testing.TestJwk}: the TEST ONLY fixture keys as JWK and JWK Set JSON, ML-DSA
 *   ({@code AKP}) keys from raw public keys, and the malformed, weak and unsupported keys a key-set parser must
 *   skip;</li>
 *   <li>{@link com.revetsec.testing.JsonText}: JSON text written without Revetsec's codec, for the raw values those
 *   two helpers take;</li>
 *   <li>{@link com.revetsec.testing.WycheproofVectors}: the vendored Project Wycheproof files, handed out only after
 *   their manifest, file set, structure and {@code SOURCE.txt} counts check out;</li>
 *   <li>{@link com.revetsec.testing.MlDsaRuntime}: which branch an ML-DSA test takes on this Java runtime, provided
 *   or absent, asserted on Java 24 and later and published as a report entry, so no test is skipped;</li>
 *   <li>{@link com.revetsec.testing.MlDsaTestKeys}: ML-DSA keys, deterministic signatures and compact JWS from
 *   Bouncy Castle's lightweight API on every runtime, keys with chosen formats and encodings, and Bouncy Castle's JCA
 *   provider installed last for serialized tests;</li>
 *   <li>{@link com.revetsec.testing.MlDsaTestProvider}: a test-only JCA provider, installed first for serialized
 *   tests, whose ML-DSA {@code KeyFactory} returns keys with another encoding, a {@code null} format or a throwing
 *   accessor, so re-encoding refusals run on every runtime;</li>
 *   <li>{@link com.revetsec.testing.ProviderSamples}: the message shapes of real providers in
 *   {@code src/test/resources/provider-samples/}, checked against their manifest and turned into one test each, with
 *   {@link com.revetsec.testing.SampleObject} to read them;</li>
 *   <li>{@link com.revetsec.testing.CannedHttpClient}: an {@code HttpClient} that returns prepared responses without
 *   a network connection.</li>
 * </ul>
 * Test assertions never sleep. Servers release every wait when they close, and the only timed pacing is
 * {@code RawTlsServer}'s server-side trickle, which runs on the server's own scheduled executor.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@NullMarked
package com.revetsec.testing;

import org.jspecify.annotations.NullMarked;
