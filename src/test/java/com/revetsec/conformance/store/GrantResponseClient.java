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

package com.revetsec.conformance.store;

import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.ThreadSafe;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import java.io.IOException;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.ProxySelector;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.Flow;


/** Produces real refresh results without a socket, DNS or a dependency on provider test fixtures. */
@ThreadSafe
final class GrantResponseClient extends HttpClient {
	private final @NonNull Runnable onSubmit;
	enum Reply { SEED, ROTATE, RETAIN, REFUSE, NONCE }
	private final @NonNull Reply reply;
	private final java.util.concurrent.atomic.@NonNull AtomicInteger count = new java.util.concurrent.atomic.AtomicInteger();

	GrantResponseClient(@NonNull Runnable onSubmit, @NonNull Reply reply) {
		this.onSubmit = onSubmit;
		this.reply = reply;
	}

	private @NonNull Response reply(@NonNull HttpRequest request) {
		var json = Map.of("Content-Type", "application/json");
		if (request.uri().getPath().equals("/revoke")) return new Response(200, json, "");
		if (this.reply == Reply.REFUSE) return new Response(400, json, "{\"error\":\"invalid_grant\"}");
		if (this.reply == Reply.NONCE && this.count.incrementAndGet() == 1)
			return new Response(400, Map.of("Content-Type", "application/json", "DPoP-Nonce", "test-nonce"),
					"{\"error\":\"use_dpop_nonce\"}");
		String type = request.headers().firstValue("DPoP").isPresent() ? "DPoP" : "Bearer";
		String refresh = this.reply == Reply.RETAIN ? "" : ",\"refresh_token\":\""
				+ (this.reply == Reply.SEED ? "test-original" : "test-rotated") + "\"";
		return new Response(200, json, "{\"access_token\":\"test-access\",\"token_type\":\"" + type + "\"" + refresh + ",\"expires_in\":300}");
	}

	@Override
	public <T> @NonNull CompletableFuture<@NonNull HttpResponse<@NonNull T>> sendAsync(@NonNull HttpRequest request,
			HttpResponse.@NonNull BodyHandler<@NonNull T> responseBodyHandler) {
		this.onSubmit.run();
		Response response = reply(request);
		HttpResponse.BodySubscriber<T> subscriber = responseBodyHandler.apply(response);
		subscriber.onSubscribe(new Flow.Subscription() {
			@Override
			public void request(long n) {
				// The whole body is delivered below, within the first demand.
			}

			@Override
			public void cancel() {
				// Nothing to close.
			}
		});
		if (response.body.length > 0)
			subscriber.onNext(List.of(ByteBuffer.wrap(response.body.clone())));
		subscriber.onComplete();
		// Revetsec completes an exchange from its own body subscriber and never waits for this future.
		return new CompletableFuture<>();
	}

	@Override
	public <T> @NonNull CompletableFuture<@NonNull HttpResponse<@NonNull T>> sendAsync(@NonNull HttpRequest request,
			HttpResponse.@NonNull BodyHandler<@NonNull T> responseBodyHandler,
			HttpResponse.@NonNull PushPromiseHandler<@NonNull T> pushPromiseHandler) {
		return sendAsync(request, responseBodyHandler);
	}

	@Override
	public <T> @NonNull HttpResponse<@NonNull T> send(@NonNull HttpRequest request,
			HttpResponse.@NonNull BodyHandler<@NonNull T> responseBodyHandler) throws IOException {
		throw new IOException("GrantResponseClient only sends asynchronously");
	}

	@Override
	public @NonNull Optional<@NonNull CookieHandler> cookieHandler() {
		return Optional.empty();
	}

	@Override
	public @NonNull Optional<@NonNull Duration> connectTimeout() {
		return Optional.empty();
	}

	@Override
	public HttpClient.@NonNull Redirect followRedirects() {
		return HttpClient.Redirect.NEVER;
	}

	@Override
	public @NonNull Optional<@NonNull ProxySelector> proxy() {
		return Optional.empty();
	}

	@Override
	public @NonNull SSLContext sslContext() {
		try {
			return SSLContext.getDefault();
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
	}

	@Override
	public @NonNull SSLParameters sslParameters() {
		return new SSLParameters();
	}

	@Override
	public @NonNull Optional<@NonNull Authenticator> authenticator() {
		return Optional.empty();
	}

	@Override
	public HttpClient.@NonNull Version version() {
		return HttpClient.Version.HTTP_1_1;
	}

	@Override
	public @NonNull Optional<@NonNull Executor> executor() {
		return Optional.empty();
	}

	@Immutable
	private static final class Response implements HttpResponse.ResponseInfo {

		private final int status;
		private final HttpHeaders headers;
		private final byte[] body;

		private Response(@NonNull Integer status, @NonNull Map<@NonNull String, @NonNull String> headers,
				@NonNull String body) {
			Map<String, List<String>> values = new LinkedHashMap<>();
			headers.forEach((name, value) -> values.put(name, List.of(value)));
			this.status = status;
			this.headers = HttpHeaders.of(values, (name, value) -> true);
			this.body = body.getBytes(StandardCharsets.UTF_8);
		}

		@Override
		public int statusCode() {
			return this.status;
		}

		@Override
		public @NonNull HttpHeaders headers() {
			return this.headers;
		}

		@Override
		public HttpClient.@NonNull Version version() {
			return HttpClient.Version.HTTP_1_1;
		}
	}
}
