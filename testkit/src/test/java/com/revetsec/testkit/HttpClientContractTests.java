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

import com.revetsec.jose.JwksUnavailableException;
import com.revetsec.jose.RemoteJwksSource;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;

import static java.util.Objects.requireNonNull;

/**
 * What an {@link HttpClient} that answers from memory must do for a caller's body handler and subscriber. Any such
 * client can run it.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@Timeout(60)
abstract class HttpClientContractTests {
	static final URI ADDRESS = URI.create("https://login.example.com/document");
	private static final String LARGE_BODY = "0123456789abcdef".repeat(4_096);

	/**
	 * A client that answers {@link #ADDRESS} with one response.
	 */
	abstract @NonNull HttpClient clientAnswering(@NonNull Integer status, @NonNull Map<@NonNull String, @NonNull String> headers,
			@NonNull String body);

	@Test
	void sendReturnsTheStatusHeadersAndBody() throws Exception {
		HttpClient client = clientAnswering(201, Map.of("content-type", "text/plain", "x-example", "yes"), "café");
		HttpRequest request = HttpRequest.newBuilder(ADDRESS).build();

		HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

		Assertions.assertEquals(201, response.statusCode());
		Assertions.assertEquals("café", response.body());
		Assertions.assertEquals("yes", response.headers().firstValue("X-Example").orElseThrow());
		Assertions.assertEquals(ADDRESS, response.uri());
		Assertions.assertSame(request, response.request());
		Assertions.assertTrue(response.previousResponse().isEmpty());
		Assertions.assertTrue(response.sslSession().isEmpty());
	}

	@Test
	void sendAsyncCompletesWithTheResponse() {
		CompletableFuture<HttpResponse<String>> response = clientAnswering(200, Map.of(), "text")
				.sendAsync(HttpRequest.newBuilder(ADDRESS).build(), HttpResponse.BodyHandlers.ofString());

		Assertions.assertTrue(response.isDone());
		Assertions.assertEquals("text", response.join().body());
	}

	@Test
	void sendAsyncAcceptsAPushHandler() {
		CompletableFuture<HttpResponse<String>> response = clientAnswering(200, Map.of(), "text").sendAsync(
				HttpRequest.newBuilder(ADDRESS).build(), HttpResponse.BodyHandlers.ofString(),
				(initiating, pushed, acceptor) -> Assertions.fail("nothing is pushed"));

		Assertions.assertTrue(response.isDone());
		Assertions.assertEquals(200, response.join().statusCode());
	}

	@Test
	void theHandlerSeesTheStatusAndHeadersBeforeTheBodyOnTheCallingThread() {
		List<String> events = new ArrayList<>();
		RecordingSubscriber subscriber = new RecordingSubscriber(events, 1);
		clientAnswering(503, Map.of("retry-after", "5"), "x").sendAsync(HttpRequest.newBuilder(ADDRESS).build(),
				info -> {
					events.add(info.statusCode() + " " + info.headers().firstValue("retry-after").orElseThrow() + " "
							+ Thread.currentThread().getName());
					return subscriber;
				});

		Assertions.assertEquals(List.of("503 5 " + Thread.currentThread().getName(), "subscribed", "item", "complete"),
				events);
		Assertions.assertEquals(Collections.nCopies(3, Thread.currentThread()), subscriber.threads);
	}

	@Test
	void anEmptyBodyCompletesWithoutAnItem() {
		List<String> events = new ArrayList<>();
		CompletableFuture<HttpResponse<String>> response = clientAnswering(200, Map.of(), "")
				.sendAsync(HttpRequest.newBuilder(ADDRESS).build(), info -> new RecordingSubscriber(events, 1));

		Assertions.assertEquals(List.of("subscribed", "complete"), events);
		Assertions.assertTrue(response.isDone());
		Assertions.assertEquals("", response.join().body());
	}

	@Test
	void aLargeBodyArrivesInPartsAndOnlyAsRequested() {
		List<String> events = new ArrayList<>();
		RecordingSubscriber subscriber = new RecordingSubscriber(events, 0);
		CompletableFuture<HttpResponse<String>> response = clientAnswering(200, Map.of(), LARGE_BODY)
				.sendAsync(HttpRequest.newBuilder(ADDRESS).build(), info -> subscriber);

		Assertions.assertEquals(List.of("subscribed"), events, "nothing arrives before it is requested");
		subscriber.subscription().request(1);
		Assertions.assertEquals(List.of("subscribed", "item"), events);
		Assertions.assertFalse(response.isDone());

		subscriber.subscription().request(Long.MAX_VALUE);
		subscriber.subscription().request(Long.MAX_VALUE);
		Assertions.assertEquals("complete", events.get(events.size() - 1));
		Assertions.assertTrue(events.size() > 3, "a large body has several parts");
		Assertions.assertEquals(LARGE_BODY, response.join().body());
	}

	@Test
	void aRequestForNoItemsIsAnError() {
		List<String> events = new ArrayList<>();
		RecordingSubscriber subscriber = new RecordingSubscriber(events, 0);
		CompletableFuture<HttpResponse<String>> response = clientAnswering(200, Map.of(), "text")
				.sendAsync(HttpRequest.newBuilder(ADDRESS).build(), info -> subscriber);

		subscriber.subscription().request(0);

		Assertions.assertEquals(List.of("subscribed", "error"), events);
		Assertions.assertTrue(response.isCompletedExceptionally());
	}

	@Test
	void cancellingStopsTheBodyAndFailsTheResponse() {
		List<String> events = new ArrayList<>();
		RecordingSubscriber subscriber = new RecordingSubscriber(events, 0);
		CompletableFuture<HttpResponse<String>> response = clientAnswering(200, Map.of(), LARGE_BODY)
				.sendAsync(HttpRequest.newBuilder(ADDRESS).build(), info -> subscriber);

		subscriber.subscription().request(1);
		subscriber.subscription().cancel();
		subscriber.subscription().request(Long.MAX_VALUE);

		Assertions.assertEquals(List.of("subscribed", "item"), events);
		Assertions.assertTrue(response.isCompletedExceptionally());
	}

	@Test
	void aSubscriberThatCancelsAtOnceReceivesNothingAndKeepsItsOwnFailure() {
		List<String> events = new ArrayList<>();
		IllegalStateException refusal = new IllegalStateException("refused");
		CompletableFuture<HttpResponse<String>> response = clientAnswering(200, Map.of(), LARGE_BODY)
				.sendAsync(HttpRequest.newBuilder(ADDRESS).build(), info -> new RecordingSubscriber(events, 1) {
					@Override
					public void onSubscribe(Flow.@NonNull Subscription subscription) {
						subscription.cancel();
						this.body.completeExceptionally(refusal);
					}
				});

		Assertions.assertEquals(List.of(), events);
		Assertions.assertSame(refusal, Assertions.assertThrows(CompletionException.class, response::join).getCause());
	}

	@Test
	void aHandlerOrSubscriberThatThrowsFailsTheResponse() {
		IllegalStateException failure = new IllegalStateException("broken");
		HttpClient client = clientAnswering(200, Map.of(), "text");
		CompletableFuture<HttpResponse<String>> fromHandler = client.sendAsync(HttpRequest.newBuilder(ADDRESS).build(),
				info -> {
					throw failure;
				});
		CompletableFuture<HttpResponse<String>> fromSubscriber = client.sendAsync(HttpRequest.newBuilder(ADDRESS).build(),
				info -> new RecordingSubscriber(new ArrayList<>(), 1) {
					@Override
					public void onNext(@NonNull List<@NonNull ByteBuffer> item) {
						throw failure;
					}
				});

		for (CompletableFuture<?> response : List.of(fromHandler, fromSubscriber))
			Assertions.assertSame(failure, Assertions.assertThrows(CompletionException.class, response::join).getCause());
	}

	@Test
	void redirectsAreReturnedAndNothingAmbientIsUsed() throws Exception {
		HttpClient client = clientAnswering(302, Map.of("location", "https://elsewhere.example.com/"), "");

		Assertions.assertEquals(302, client.send(HttpRequest.newBuilder(ADDRESS).build(),
				HttpResponse.BodyHandlers.discarding()).statusCode());
		Assertions.assertEquals(HttpClient.Redirect.NEVER, client.followRedirects());
		Assertions.assertTrue(client.authenticator().isEmpty());
		Assertions.assertTrue(client.cookieHandler().isEmpty());
		Assertions.assertTrue(client.proxy().isEmpty());
		Assertions.assertTrue(client.executor().isEmpty());
		Assertions.assertTrue(client.connectTimeout().isEmpty());
		Assertions.assertEquals(HttpClient.Version.HTTP_1_1, client.version());
		Assertions.assertNotNull(client.sslContext());
		Assertions.assertNotNull(client.sslParameters());
	}

	@Test
	void revetsecStillChecksTheResponse() {
		Map<String, String> json = Map.of("content-type", "application/json");
		String tooLarge = "{\"keys\":[],\"x\":\"" + "x".repeat(2_000_000) + "\"}";
		for (HttpClient client : List.of(clientAnswering(200, json, tooLarge), clientAnswering(200, Map.of(), "{\"keys\":[]}"),
				clientAnswering(302, Map.of("location", ADDRESS.toString()), ""), clientAnswering(500, json, "{}")))
			Assertions.assertThrows(JwksUnavailableException.class,
					() -> RemoteJwksSource.withUri(ADDRESS).httpClient(client).build().warmUp());
	}

	/**
	 * Records each signal and requests a fixed number of items at the start and after every item.
	 */
	static class RecordingSubscriber implements HttpResponse.BodySubscriber<@NonNull String> {
		final CompletableFuture<@NonNull String> body = new CompletableFuture<>();
		final List<@NonNull Thread> threads = new ArrayList<>();
		private final List<@NonNull String> events;
		private final long demand;
		private final ByteArrayOutputStream received = new ByteArrayOutputStream();
		private Flow.@Nullable Subscription subscription;

		RecordingSubscriber(@NonNull List<@NonNull String> events, long demand) {
			this.events = events;
			this.demand = demand;
		}

		Flow.@NonNull Subscription subscription() {
			return requireNonNull(this.subscription);
		}

		@Override
		public @NonNull CompletionStage<@NonNull String> getBody() {
			return this.body;
		}

		@Override
		public void onSubscribe(Flow.@NonNull Subscription value) {
			this.subscription = value;
			if (this.demand > 0)
				value.request(this.demand);
			// Recorded last: an item that arrives inside this method would be recorded before it.
			record("subscribed");
		}

		@Override
		public void onNext(@NonNull List<@NonNull ByteBuffer> item) {
			record("item");
			for (ByteBuffer buffer : item) {
				byte[] bytes = new byte[buffer.remaining()];
				buffer.get(bytes);
				this.received.writeBytes(bytes);
			}
			if (this.demand > 0)
				subscription().request(this.demand);
		}

		@Override
		public void onError(@NonNull Throwable failure) {
			record("error");
			this.body.completeExceptionally(failure);
		}

		@Override
		public void onComplete() {
			record("complete");
			this.body.complete(this.received.toString(StandardCharsets.UTF_8));
		}

		private void record(@NonNull String event) {
			this.events.add(event);
			this.threads.add(Thread.currentThread());
		}
	}
}
