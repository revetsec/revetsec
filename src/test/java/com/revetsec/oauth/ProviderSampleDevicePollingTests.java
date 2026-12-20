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
package com.revetsec.oauth;

import com.revetsec.testing.CannedHttpClient;
import com.revetsec.testing.ProviderSamples;
import com.revetsec.testing.SampleObject;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * The device-polling samples of {@link ProviderSamples}: an optional answer to the start request, then one answer for
 * each poll. The polls use a grant with a test clock, because the public start method measures real time.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class ProviderSampleDevicePollingTests {
	private static final URI DEVICE_ENDPOINT = URI.create("https://idp.example/device");
	private static final URI TOKEN_ENDPOINT = URI.create("https://idp.example/token");
	private static final URI VERIFICATION_URI = URI.create("https://verify.example/device");
	private static final Set<String> SCOPES = Set.of("read");

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> devicePolling() {
		return ProviderSamples.tests("device-polling", sample -> {
			CannedHttpClient http = new CannedHttpClient();
			AuthorizationServerMetadata metadata = AuthorizationServerMetadata.withIssuer("https://idp.example")
					.deviceAuthorizationEndpoint(DEVICE_ENDPOINT).tokenEndpoint(TOKEN_ENDPOINT).build();
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("client")
					.clientAuthentication(ClientAuthentication.fromClientSecretPost("secret"))
					.googleDeviceAuthorizationCompatibility(sample.isSet("googleDeviceAuthorizationCompatibility"))
					.httpClient(http).clock(ProviderSamples.CLOCK).build();
			if (sample.has("start")) {
				sample.getObject("start").respond(http, DEVICE_ENDPOINT);
				DeviceAuthorization started = assertInstanceOf(DeviceAuthorizationResult.Started.class, client
						.beginDeviceAuthorizationResult(TokenRequestOptions.builder().scopes(SCOPES).build())).getAuthorization();
				assertEquals(VERIFICATION_URI, started.getVerificationUri());
				started.cancel();
			}

			AtomicLong nanos = new AtomicLong();
			Duration interval = Duration.ofSeconds(5);
			DeviceAuthorization grant = new DeviceAuthorization(client, metadata, SCOPES, "device-code", "ABCD-EFGH",
					VERIFICATION_URI, null, Duration.ofMinutes(10), interval, nanos.get(), nanos::get);
			List<SampleObject> polls = sample.getObjects("polls");
			polls.forEach(poll -> poll.respond(http, TOKEN_ENDPOINT));
			List<String> answers = new ArrayList<>();
			Duration wait = interval;
			DeviceTokenPollResult result;
			do {
				nanos.addAndGet(wait.toNanos());
				result = grant.pollResult();
				if (result instanceof DeviceTokenPollResult.Retryable retryable) {
					answers.add(retryable.getReason().name());
					wait = retryable.getRetryAfter();
				}
			} while (result instanceof DeviceTokenPollResult.Retryable && answers.size() < polls.size());
			assertEquals(sample.getTexts("answers"), answers);
			assertEquals(polls.size(), http.getRequests().stream().filter(TOKEN_ENDPOINT::equals).count());

			if (result instanceof DeviceTokenPollResult.Rejected rejected)
				return ProviderSamples.REFUSED + rejected.getError();
			if (result instanceof DeviceTokenPollResult.Closed closed)
				return ProviderSamples.REFUSED + closed.getReason();
			assertEquals(Set.copyOf(sample.getTexts("grantedScopes")),
					assertInstanceOf(DeviceTokenPollResult.Succeeded.class, result).getTokens().getGrantedScopes().orElseThrow());
			return ProviderSamples.ACCEPTED;
		});
	}
}
