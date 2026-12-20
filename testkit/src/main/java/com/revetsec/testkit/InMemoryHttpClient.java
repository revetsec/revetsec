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

package com.revetsec.testkit;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import java.io.ByteArrayOutputStream;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static java.util.Objects.requireNonNull;

/**
 * An {@link HttpClient} that answers from memory, on the calling thread, without DNS, a socket or a certificate.
 * <p>
 * It keeps the parts of the contract that Revetsec's own checks depend on: the request body is read from its
 * publisher, the caller's body handler sees the status and headers first, its subscriber receives the body in chunks
 * as it asks for them, and cancelling stops the delivery. Size, media type, framing and deadline checks therefore run
 * as they do against a real server. The request's own timeout covers only the wait for the request body, because the
 * answer is then ready at once. Redirects are never followed, and no TLS session is reported.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
final class InMemoryHttpClient extends HttpClient {
	/**
	 * The largest buffer the JDK's own client hands to a subscriber.
	 */
	static final int CHUNK_SIZE = 16_384;

	private final @NonNull RequestHandler handler;

	InMemoryHttpClient(@NonNull RequestHandler handler) {
		this.handler = requireNonNull(handler);
	}

	/**
	 * Answers one request, or fails as a connection does.
	 */
	@FunctionalInterface
	interface RequestHandler {
		@NonNull Reply handle(@NonNull HttpRequest request, byte @NonNull [] body) throws IOException;
	}

	@Override
	public <T> @NonNull HttpResponse<@NonNull T> send(@NonNull HttpRequest request,
			HttpResponse.@NonNull BodyHandler<@NonNull T> responseBodyHandler) throws IOException, InterruptedException {
		CompletableFuture<HttpResponse<T>> response = sendAsync(request, responseBodyHandler);
		try {
			return response.get();
		} catch (InterruptedException interrupted) {
			response.cancel(true);
			throw interrupted;
		} catch (ExecutionException failure) {
			Throwable cause = failure.getCause();
			if (cause instanceof IOException exception)
				throw exception;
			if (cause instanceof RuntimeException exception)
				throw exception;
			if (cause instanceof Error error)
				throw error;
			throw new IOException(cause);
		}
	}

	@Override
	public <T> @NonNull CompletableFuture<@NonNull HttpResponse<@NonNull T>> sendAsync(@NonNull HttpRequest request,
			HttpResponse.@NonNull BodyHandler<@NonNull T> responseBodyHandler) {
		requireNonNull(request);
		requireNonNull(responseBodyHandler);
		CompletableFuture<HttpResponse<T>> result = new CompletableFuture<>();
		readBody(request).whenComplete((body, failure) -> {
			if (failure != null) {
				result.completeExceptionally(failure instanceof TimeoutException
						? new HttpTimeoutException("request timed out") : failure);
				return;
			}
			try {
				deliver(request, this.handler.handle(request, body), responseBodyHandler, result);
			} catch (IOException | RuntimeException | Error exception) {
				result.completeExceptionally(exception);
			}
		});
		return result;
	}

	@Override
	public <T> @NonNull CompletableFuture<@NonNull HttpResponse<@NonNull T>> sendAsync(@NonNull HttpRequest request,
			HttpResponse.@NonNull BodyHandler<@NonNull T> responseBodyHandler,
			HttpResponse.@Nullable PushPromiseHandler<@NonNull T> pushPromiseHandler) {
		// HTTP/1.1 has no push, so the handler is never called.
		return sendAsync(request, responseBodyHandler);
	}

	private static @NonNull CompletableFuture<byte @NonNull []> readBody(@NonNull HttpRequest request) {
		CompletableFuture<byte[]> body = new CompletableFuture<>();
		request.bodyPublisher().ifPresentOrElse(publisher -> publisher.subscribe(new RequestBodyReader(body)),
				() -> body.complete(new byte[0]));
		request.timeout().ifPresent(timeout ->
				body.orTimeout(TimeUnit.NANOSECONDS.convert(timeout), TimeUnit.NANOSECONDS));
		return body;
	}

	private static <T> void deliver(@NonNull HttpRequest request, @NonNull Reply reply,
			HttpResponse.@NonNull BodyHandler<@NonNull T> responseBodyHandler,
			@NonNull CompletableFuture<@NonNull HttpResponse<@NonNull T>> result) {
		HttpResponse.BodySubscriber<T> subscriber = requireNonNull(responseBodyHandler.apply(reply));
		subscriber.getBody().whenComplete((body, failure) -> {
			if (failure != null)
				result.completeExceptionally(failure);
			else
				result.complete(new InMemoryHttpResponse<>(request, reply, body));
		});
		new Delivery(reply.body, subscriber, result).start();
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
		} catch (NoSuchAlgorithmException unavailable) {
			throw new IllegalStateException("This Java runtime has no default TLS context.", unavailable);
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

	@Override
	public @NonNull String toString() {
		return "InMemoryHttpClient{}";
	}

	/**
	 * A status, headers and a body.
	 */
	@Immutable
	static final class Reply implements HttpResponse.ResponseInfo {
		private final int status;
		private final @NonNull HttpHeaders headers;
		private final byte @NonNull [] body;

		Reply(@NonNull Integer status, @NonNull Map<@NonNull String, @NonNull String> headers, @NonNull String body) {
			this.status = status;
			this.body = body.getBytes(StandardCharsets.UTF_8);
			Map<String, List<String>> fields = new LinkedHashMap<>();
			headers.forEach((name, value) -> fields.put(name, List.of(value)));
			fields.put("content-length", List.of(Integer.toString(this.body.length)));
			this.headers = HttpHeaders.of(fields, (name, value) -> true);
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

	/**
	 * Collects a request body. A publisher's signals are serial.
	 */
	@NotThreadSafe
	private static final class RequestBodyReader implements Flow.Subscriber<@NonNull ByteBuffer> {
		private final @NonNull CompletableFuture<byte @NonNull []> body;
		private final @NonNull ByteArrayOutputStream received = new ByteArrayOutputStream();

		private RequestBodyReader(@NonNull CompletableFuture<byte @NonNull []> body) {
			this.body = body;
		}

		@Override
		public void onSubscribe(Flow.@NonNull Subscription subscription) {
			subscription.request(Long.MAX_VALUE);
		}

		@Override
		public void onNext(@NonNull ByteBuffer item) {
			byte[] bytes = new byte[item.remaining()];
			item.get(bytes);
			this.received.writeBytes(bytes);
		}

		@Override
		public void onError(@NonNull Throwable failure) {
			this.body.completeExceptionally(failure);
		}

		@Override
		public void onComplete() {
			this.body.complete(this.received.toByteArray());
		}
	}

	/**
	 * Delivers one body as the subscriber asks for it. Signals never nest or overlap: a request or a cancellation made
	 * inside a signal, or on another thread, takes effect after the current signal returns.
	 */
	@ThreadSafe
	private static final class Delivery implements Flow.Subscription {
		private final byte @NonNull [] body;
		private final Flow.@NonNull Subscriber<@NonNull List<@NonNull ByteBuffer>> subscriber;
		private final @NonNull CompletableFuture<?> result;
		private final @NonNull AtomicLong demand = new AtomicLong();
		// Starts at one, so nothing is signalled until onSubscribe has returned.
		private final @NonNull AtomicInteger pending = new AtomicInteger(1);
		private volatile boolean cancelled;
		private volatile boolean demandInvalid;
		// Touched only by the thread that is delivering; the pending counter orders those threads.
		private int offset;
		private boolean finished;

		private Delivery(byte @NonNull [] body, Flow.@NonNull Subscriber<@NonNull List<@NonNull ByteBuffer>> subscriber,
				@NonNull CompletableFuture<?> result) {
			this.body = body;
			this.subscriber = subscriber;
			this.result = result;
		}

		private void start() {
			this.subscriber.onSubscribe(this);
			drain();
		}

		@Override
		public void request(long count) {
			if (count <= 0)
				this.demandInvalid = true;
			else
				this.demand.accumulateAndGet(count, (current, added) ->
						current + added < 0 ? Long.MAX_VALUE : current + added);
			signal();
		}

		@Override
		public void cancel() {
			this.cancelled = true;
			signal();
		}

		private void signal() {
			if (this.pending.getAndIncrement() == 0)
				drain();
		}

		private void drain() {
			int handled = this.pending.get();
			do {
				try {
					deliverAvailable();
				} catch (RuntimeException | Error failure) {
					this.finished = true;
					this.result.completeExceptionally(failure);
				}
				handled = this.pending.addAndGet(-handled);
			} while (handled != 0);
		}

		private void deliverAvailable() {
			while (!this.finished) {
				if (this.cancelled) {
					this.finished = true;
					// The subscriber's own outcome, if it set one, has already completed the result.
					this.result.completeExceptionally(new IOException("The response body was cancelled."));
				} else if (this.demandInvalid) {
					this.finished = true;
					this.subscriber.onError(new IllegalArgumentException("The requested number of items must be positive."));
				} else if (this.offset == this.body.length) {
					this.finished = true;
					this.subscriber.onComplete();
				} else if (this.demand.get() == 0) {
					return;
				} else {
					this.demand.updateAndGet(current -> current == Long.MAX_VALUE ? current : current - 1);
					int length = Math.min(CHUNK_SIZE, this.body.length - this.offset);
					ByteBuffer chunk = ByteBuffer.allocate(length).put(this.body, this.offset, length).flip();
					this.offset += length;
					this.subscriber.onNext(List.of(chunk.asReadOnlyBuffer()));
				}
			}
		}
	}

	@Immutable
	private static final class InMemoryHttpResponse<T> implements HttpResponse<@NonNull T> {
		private final @NonNull HttpRequest request;
		private final @NonNull Reply reply;
		private final @Nullable T body;

		private InMemoryHttpResponse(@NonNull HttpRequest request, @NonNull Reply reply, @Nullable T body) {
			this.request = request;
			this.reply = reply;
			this.body = body;
		}

		@Override
		public int statusCode() {
			return this.reply.status;
		}

		@Override
		public @NonNull HttpRequest request() {
			return this.request;
		}

		@Override
		public @NonNull Optional<@NonNull HttpResponse<@NonNull T>> previousResponse() {
			return Optional.empty();
		}

		@Override
		public @NonNull HttpHeaders headers() {
			return this.reply.headers;
		}

		@Override
		public @Nullable T body() {
			return this.body;
		}

		@Override
		public @NonNull Optional<@NonNull SSLSession> sslSession() {
			return Optional.empty();
		}

		@Override
		public @NonNull URI uri() {
			return this.request.uri();
		}

		@Override
		public HttpClient.@NonNull Version version() {
			return this.reply.version();
		}

		@Override
		public @NonNull String toString() {
			return "InMemoryHttpResponse{status=" + this.reply.status + "}";
		}
	}
}
