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

package example.workload;

import com.revetsec.oauth.ClientAssertionProvider;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.ThreadSafe;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Asks the GitHub Actions runner for this job's identity token. The job needs the {@code id-token: write} permission.
 * GitHub gives the job a request URL and a bearer token for it, not a file, so this is a callback.
 */
@ThreadSafe
public final class GitHubActionsIdentity implements ClientAssertionProvider {
	// A compact JWT has no characters that JSON escapes, so this reads the one member that matters.
	private static final Pattern VALUE = Pattern.compile("\"value\"\\s*:\\s*\"([A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)\"");
	private final @NonNull HttpClient http;
	private final @NonNull URI request;
	private final @NonNull String requestToken;

	/**
	 * Uses the runner's ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN. The URL already has a query.
	 */
	public GitHubActionsIdentity(@NonNull HttpClient http, @NonNull String requestUrl, @NonNull String requestToken,
			@NonNull String audience) {
		this.http = http;
		this.request = URI.create(requestUrl + "&audience=" + URLEncoder.encode(audience, StandardCharsets.UTF_8));
		this.requestToken = requestToken;
	}

	/** Runs on the thread of the request that needs the token, and only for as long as that request may still take. */
	@Override public @NonNull String getClientAssertion(@NonNull Duration remainingBudget) {
		CompletableFuture<HttpResponse<String>> exchange = this.http.sendAsync(HttpRequest.newBuilder(this.request)
				.header("Authorization", "Bearer " + this.requestToken).build(), HttpResponse.BodyHandlers.ofString());
		try {
			HttpResponse<String> response = exchange.get(remainingBudget.toNanos(), TimeUnit.NANOSECONDS);
			Matcher value = VALUE.matcher(response.body());
			if (response.statusCode() != 200 || !value.find())
				throw new IllegalStateException("The runner issued no identity token (status " + response.statusCode() + ").");
			return value.group(1);
		} catch (InterruptedException interrupted) {
			Thread.currentThread().interrupt();
			throw new IllegalStateException("Interrupted while requesting an identity token.");
		} catch (ExecutionException | TimeoutException failure) {
			throw new UncheckedIOException(new IOException("The runner did not answer."));
		} finally {
			exchange.cancel(true);
		}
	}
}
