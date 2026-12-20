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

import com.revetsec.testkit.InMemoryHttpClient.Reply;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Flow;

/**
 * Runs the client contract on the kit's client, and checks what it does with requests.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class InMemoryHttpClientTests extends HttpClientContractTests {
	@Override
	@NonNull HttpClient clientAnswering(@NonNull Integer status, @NonNull Map<@NonNull String, @NonNull String> headers,
			@NonNull String body) {
		return new InMemoryHttpClient((request, received) -> {
			Assertions.assertEquals(ADDRESS, request.uri());
			return new Reply(status, headers, body);
		});
	}

	@Test
	void theRequestBodyIsReadFromItsPublisher() throws Exception {
		HttpClient client = new InMemoryHttpClient((request, body) ->
				new Reply(200, Map.of(), request.method() + ":" + new String(body, StandardCharsets.UTF_8)));

		Assertions.assertEquals("GET:", echo(client, HttpRequest.newBuilder(ADDRESS)));
		Assertions.assertEquals("POST:", echo(client, HttpRequest.newBuilder(ADDRESS)
				.POST(HttpRequest.BodyPublishers.noBody())));
		Assertions.assertEquals("POST:a=b", echo(client, HttpRequest.newBuilder(ADDRESS)
				.POST(HttpRequest.BodyPublishers.ofString("a=b"))));
		Assertions.assertEquals("PUT:onetwo", echo(client, HttpRequest.newBuilder(ADDRESS)
				.PUT(HttpRequest.BodyPublishers.ofByteArrays(List.of("one".getBytes(StandardCharsets.UTF_8),
						"two".getBytes(StandardCharsets.UTF_8))))));
	}

	@Test
	void aRequestBodyThatFailsFailsTheRequest() {
		IOException failure = new IOException("unreadable");
		HttpRequest request = HttpRequest.newBuilder(ADDRESS).POST(HttpRequest.BodyPublishers.fromPublisher(
				(Flow.Publisher<ByteBuffer>) subscriber -> {
					subscriber.onSubscribe(new Flow.Subscription() {
						@Override
						public void request(long count) {
							subscriber.onError(failure);
						}

						@Override
						public void cancel() {
							// Nothing to release.
						}
					});
				})).build();
		HttpClient client = new InMemoryHttpClient((ignored, body) -> Assertions.fail("the request was incomplete"));

		Assertions.assertSame(failure, Assertions.assertThrows(IOException.class,
				() -> client.send(request, HttpResponse.BodyHandlers.discarding())));
	}

	@Test
	void aRequestBodyThatNeverArrivesEndsWithTheRequestTimeout() {
		HttpRequest request = HttpRequest.newBuilder(ADDRESS).timeout(Duration.ofMillis(20))
				.POST(HttpRequest.BodyPublishers.fromPublisher(subscriber -> {
					// A stalled publisher signals nothing.
				})).build();
		HttpClient client = new InMemoryHttpClient((ignored, body) -> Assertions.fail("the request was incomplete"));

		Assertions.assertThrows(HttpTimeoutException.class,
				() -> client.send(request, HttpResponse.BodyHandlers.discarding()));
		CompletableFuture<HttpResponse<Void>> response = client.sendAsync(request, HttpResponse.BodyHandlers.discarding());
		Assertions.assertInstanceOf(HttpTimeoutException.class,
				Assertions.assertThrows(CompletionException.class, response::join).getCause());
	}

	@Test
	void aFailureToAnswerReachesSendAndSendAsync() {
		for (Exception failure : List.of(new IOException("unreachable"), new IllegalStateException("broken"))) {
			HttpClient client = new InMemoryHttpClient((request, body) -> {
				if (failure instanceof IOException exception)
					throw exception;
				throw (IllegalStateException) failure;
			});
			HttpRequest request = HttpRequest.newBuilder(ADDRESS).build();

			Assertions.assertSame(failure, Assertions.assertThrows(Exception.class,
					() -> client.send(request, HttpResponse.BodyHandlers.discarding())));
			CompletableFuture<HttpResponse<Void>> response = client.sendAsync(request,
					HttpResponse.BodyHandlers.discarding());
			Assertions.assertSame(failure, Assertions.assertThrows(CompletionException.class, response::join).getCause());
		}
	}

	@Test
	void aBodyOfExactlyOnePartHasNoEmptyPart() {
		List<String> events = new java.util.ArrayList<>();
		clientAnswering(200, Map.of(), "x".repeat(InMemoryHttpClient.CHUNK_SIZE)).sendAsync(
				HttpRequest.newBuilder(ADDRESS).build(), info -> new RecordingSubscriber(events, 1));

		Assertions.assertEquals(List.of("subscribed", "item", "complete"), events);
	}

	@Test
	void webSocketsAreNotSupported() {
		HttpClient client = clientAnswering(200, Map.of(), "");
		Assertions.assertThrows(UnsupportedOperationException.class, client::newWebSocketBuilder);
	}

	private static @NonNull String echo(@NonNull HttpClient client, HttpRequest.@NonNull Builder request)
			throws IOException, InterruptedException {
		HttpResponse<String> response = client.send(request.build(), HttpResponse.BodyHandlers.ofString());
		Assertions.assertEquals(Integer.toString(response.body().getBytes(StandardCharsets.UTF_8).length),
				response.headers().firstValue("content-length").orElseThrow());
		return response.body();
	}

	@Test
	void theUriOfTheRequestIsTheUriOfTheResponse() throws Exception {
		URI uri = URI.create("https://login.example.com/other?x=1");
		HttpClient client = new InMemoryHttpClient((request, body) -> new Reply(204, Map.of(), ""));

		Assertions.assertEquals(uri, client.send(HttpRequest.newBuilder(uri).build(),
				HttpResponse.BodyHandlers.discarding()).uri());
	}
}
