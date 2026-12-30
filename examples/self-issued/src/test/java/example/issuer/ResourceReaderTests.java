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

package example.issuer;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class ResourceReaderTests {
	@Test void localReaderRequiresBoundedJsonAndDoesNotFollowRedirects() throws Exception {
		var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 4);
		var hits = new AtomicInteger();
		try {
			server.createContext("/", exchange -> {
				try (exchange) {
					hits.incrementAndGet();
					String path = exchange.getRequestURI().getPath();
					var headers = exchange.getResponseHeaders();
					headers.set("Content-Type", path.equals("/type") ? "text/plain" : "application/json");
					if (path.equals("/duplicate")) headers.add("Content-Type", "application/json");
					if (path.equals("/302")) headers.set("Location", "/ok");
					byte[] body = switch (path) {
						case "/size" -> new byte[262145];
						case "/encoding" -> new byte[]{(byte) 0xc3};
						default -> "{}".getBytes(StandardCharsets.UTF_8);
					};
					exchange.sendResponseHeaders(path.matches("/[0-9]{3}") ? Integer.parseInt(path.substring(1)) : 200, body.length);
					exchange.getResponseBody().write(body);
				}
			});
			server.start();
			var reader = ResourceDiscovery.loopbackReader();
			var root = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
			var end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
			assertThrows(IOException.class, () -> reader.get(root, System.nanoTime() - 1));
			assertEquals(0, hits.get());
			for (var path : List.of("/302", "/size", "/503", "/encoding", "/type", "/duplicate")) {
				int before = hits.get();
				assertThrows(IOException.class, () -> reader.get(root.resolve(path), end));
				assertEquals(before + 1, hits.get());
			}
			for (var path : List.of("/404", "/410")) assertTrue(reader.get(root.resolve(path), end).isEmpty());
			assertEquals("{}", reader.get(root.resolve("/ok"), end).orElseThrow());
		} finally { server.stop(0); }
	}
}
