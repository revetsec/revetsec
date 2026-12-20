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

import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.ThreadSafe;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import java.io.IOException;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.Flow;
import java.util.concurrent.locks.ReentrantLock;

import static java.util.Objects.requireNonNull;

/**
 * An {@link HttpClient} that answers from memory on the calling thread, so a test can use any https host name without
 * DNS, a socket or a certificate. Each URI has a queue of responses: one is used per request, and the last one stays.
 * A URI without a response answers 404 with an empty body.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
public final class CannedHttpClient extends HttpClient {
	private static final int TIMED_OUT = -1;

	private final ReentrantLock lock = new ReentrantLock();
	// Guarded by lock.
	private final Map<URI, Deque<Response>> responses = new LinkedHashMap<>();
	private final List<URI> requests = new ArrayList<>();

	/**
	 * Adds a response for a URI, after any that it already has.
	 *
	 * @param uri     the exact request URI
	 * @param status  the HTTP status
	 * @param headers the response headers
	 * @param body    the body, sent as UTF-8
	 */
	public void respond(@NonNull URI uri, @NonNull Integer status, @NonNull Map<@NonNull String, @NonNull String> headers,
			@NonNull String body) {
		Response response = new Response(status, headers, body);
		this.lock.lock();
		try {
			this.responses.computeIfAbsent(requireNonNull(uri), ignored -> new ArrayDeque<>()).add(response);
		} finally {
			this.lock.unlock();
		}
	}

	/**
	 * Adds a request timeout for a URI, reported at once, after any response that it already has.
	 *
	 * @param uri the exact request URI
	 */
	public void timeOut(@NonNull URI uri) {
		respond(uri, TIMED_OUT, Map.of(), "");
	}

	/**
	 * The requested URIs, in order.
	 *
	 * @return a snapshot
	 */
	public @NonNull List<@NonNull URI> getRequests() {
		this.lock.lock();
		try {
			return List.copyOf(this.requests);
		} finally {
			this.lock.unlock();
		}
	}

	private @NonNull Response take(@NonNull URI uri) {
		this.lock.lock();
		try {
			this.requests.add(uri);
			Deque<Response> queue = this.responses.get(uri);
			if (queue == null)
				return Response.NOT_FOUND;
			return queue.size() > 1 ? queue.remove() : queue.element();
		} finally {
			this.lock.unlock();
		}
	}

	@Override
	public <T> @NonNull CompletableFuture<@NonNull HttpResponse<@NonNull T>> sendAsync(@NonNull HttpRequest request,
			HttpResponse.@NonNull BodyHandler<@NonNull T> responseBodyHandler) {
		Response response = take(request.uri());
		if (response.status == TIMED_OUT)
			return CompletableFuture.failedFuture(new HttpTimeoutException("request timed out"));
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
		throw new IOException("CannedHttpClient only sends asynchronously");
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
		private static final Response NOT_FOUND = new Response(404, Map.of(), "");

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
