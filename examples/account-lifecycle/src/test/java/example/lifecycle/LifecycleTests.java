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

package example.lifecycle;

import org.jspecify.annotations.NonNull;
import com.revetsec.oauth.TokenRequestOptions;
import com.revetsec.oauth.server.OAuthIssuerCallerResult;
import com.revetsec.oidc.*;
import com.revetsec.testkit.*;
import example.lifecycle.AccountAuthority.*;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import static example.lifecycle.LifecycleDirectory.*;
import static org.junit.jupiter.api.Assertions.*;

final class LifecycleTests {
	private final AtomicReference<Instant> now = new AtomicReference<>(Instant.now());
	private final Clock clock = ((InstantSource) this.now::get).withZone(ZoneOffset.UTC);
	private final Account north = new Account("north", "u-1"), south = new Account("south", "u-1");
	private AccountAuthority accounts;

	private @NonNull ScimTestClient client(@NonNull LocalIssuer issuer, @NonNull String credential) {
		return ScimTestClient.withBaseUri(BASE).exchange(request -> ScimTestResponse.fromResponse(
				new LifecycleDirectory(issuer.server, this.accounts, Clock.systemUTC()).dispatch(List.of(credential), request.getMethod(),
						request.getUri(), request.getHeaders(), request.toHttpBodyWithPersonalData()))).build();
	}

	@Test void harness() throws Exception { LifecycleDemo.main(new String[0]); }

	private @NonNull DelegatedRefreshCoordinator coordinator(@NonNull LocalIssuer issuer, @NonNull DelegatedRefreshStore store) {
		return DelegatedRefreshCoordinator.withOAuthClient(issuer.browser).store(store).stateSealer(issuer.sealer)
				.requestOptions(TokenRequestOptions.builder().resources(List.of(BASE)).scopes(Set.of("read")).build())
				.clock(this.clock).policyId("north-web-v1").build();
	}

	@Test void committedSuspensionWinsBeforeAdmissionAndBeforePublishingARotatedGrant() throws Exception {
		for (int pause : List.of(2, 3)) {
			this.now.set(Instant.now());
			try (var issuer = new LocalIssuer(this.clock)) {
				this.accounts = new AccountAuthority(this.clock, issuer.server);
				var scim = client(issuer, issuer.machine("sync-a"));
				var version = scim.postUser("person", "employee").getEntityTag().orElseThrow();
				var login = this.accounts.beginLogin(this.north);
				var tokens = issuer.grant("north");
				var user = assertInstanceOf(OAuthIssuerCallerResult.User.class, issuer.online(tokens.getAccessToken()));
				assertTrue(this.accounts.publishLogin(login, "session", user));
				var checkpoint = new CountDownLatch(1);
				var release = new CountDownLatch(1);
				DelegatedRefreshStore paused = new DelegatedRefreshStore() {
					private int attempt;
					@Override public @NonNull ReadResult read(@NonNull String id, @NonNull Duration remaining) { return accounts.read(id, remaining); }
					@Override public @NonNull ChangeStatus compareAndSet(@NonNull Change change, @NonNull Duration remaining) {
						if (++this.attempt == pause) {
							checkpoint.countDown();
							try { if (!release.await(10, TimeUnit.SECONDS)) return ChangeStatus.UNAVAILABLE; }
							catch (InterruptedException stopped) { Thread.currentThread().interrupt(); return ChangeStatus.UNAVAILABLE; }
						}
						return accounts.compareAndSet(change, remaining);
					}
				};
				var c = coordinator(issuer, paused);
				var seed = assertInstanceOf(DelegatedRefreshSeedResult.Prepared.class, c.prepareSeedResult("family", login.generation(), tokens));
				assertTrue(this.accounts.seed("session", seed.getChange()));
				this.now.updateAndGet(t -> t.plusSeconds(65));
				var pool = Executors.newSingleThreadExecutor();
				try {
					int before = issuer.requests();
					var rotation = pool.submit(() -> c.getAccessTokenResult("family", 0L, Duration.ofSeconds(15)));
					assertTrue(checkpoint.await(8, TimeUnit.SECONDS));
					assertEquals(before + (pause == 2 ? 0 : 1), issuer.requests());
					var neighbor = coordinator(issuer, this.accounts);
					assertInstanceOf(DelegatedRefreshResult.InProgress.class,
							neighbor.getAccessTokenResult("family", 0L, Duration.ofSeconds(5)));
					assertEquals(200, scim.setUserActive("u-1", false, version).getStatusCode());
					assertFalse(this.accounts.admitted("session"));
					assertEquals(412, scim.setUserActive("u-1", true, version).getStatusCode());
					release.countDown();
					assertFalse(rotation.get(8, TimeUnit.SECONDS) instanceof DelegatedRefreshResult.Ready);
					assertEquals(before + (pause == 2 ? 0 : 1), issuer.requests());
					assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class,
							neighbor.getAccessTokenResult("family", 0L, Duration.ofSeconds(5)));
					this.accounts.cleanup();
					assertTrue(this.accounts.clean(this.north));
				} finally {
					release.countDown();
					pool.shutdownNow();
					assertTrue(pool.awaitTermination(8, TimeUnit.SECONDS));
				}
			}
		}
	}

	@Test void callbackArrivingAfterSuspensionAddsItsOwnCleanupBeforeReactivation() throws Exception {
		try (var issuer = new LocalIssuer(this.clock)) {
			this.accounts = new AccountAuthority(this.clock, issuer.server);
			var a = client(issuer, issuer.machine("sync-a"));
			var version = a.postUser("person", "employee").getEntityTag().orElseThrow();
			var login = this.accounts.beginLogin(this.north);
			var old = issuer.grant("north").getAccessToken();
			var checked = assertInstanceOf(OAuthIssuerCallerResult.User.class, issuer.online(old));
			var other = assertInstanceOf(OAuthIssuerCallerResult.User.class, issuer.online(issuer.grant("south").getAccessToken()));
			assertFalse(this.accounts.publishLogin(login, "another-tenant", other));
			var next = a.setUserActive("u-1", false, version).getEntityTag().orElseThrow();
			assertFalse(this.accounts.publishLogin(login, "late", checked));
			var job = new Job(login, checked.getGrantValue());
			Thread.currentThread().interrupt();
			try { this.accounts.cleanup(); }
			finally { Thread.interrupted(); }
			assertEquals(Receipt.UNCERTAIN, this.accounts.receipt(job));
			assertTrue(this.accounts.claim().isEmpty());
			assertEquals(503, a.setUserActive("u-1", true, next).getStatusCode());
			assertInstanceOf(OAuthIssuerCallerResult.User.class, issuer.online(old));
			this.accounts.reconcile(job);
			assertInstanceOf(OAuthIssuerCallerResult.Rejected.class, issuer.online(old));
			assertEquals(Receipt.CONFIRMED, this.accounts.receipt(job));
			assertEquals(200, a.setUserActive("u-1", true, next).getStatusCode());
			var current = this.accounts.beginLogin(this.north);
			var fresh = issuer.grant("north");
			var caller = assertInstanceOf(OAuthIssuerCallerResult.User.class, issuer.online(fresh.getAccessToken()));
			assertTrue(this.accounts.publishLogin(current, "new-1", caller));
			assertTrue(this.accounts.publishLogin(current, "new-2", caller));
			this.accounts.logout("new-1");
			assertFalse(this.accounts.admitted("new-1"));
			assertTrue(this.accounts.admitted("new-2"));
			var restarted = coordinator(issuer, this.accounts);
			var newSeed = assertInstanceOf(DelegatedRefreshSeedResult.Prepared.class,
					restarted.prepareSeedResult("fresh-family", current.generation(), fresh));
			assertTrue(this.accounts.seed("new-2", newSeed.getChange()));
			assertInstanceOf(DelegatedRefreshResult.Ready.class, restarted.getAccessTokenResult("fresh-family", 0L, Duration.ofSeconds(5)));
			assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class, restarted.getAccessTokenResult("family", 0L, Duration.ofSeconds(5)));
			assertFalse(this.accounts.publishLogin(login, "restored", checked));
			assertTrue(this.accounts.clean(this.north));
			this.accounts.available(false);
			assertFalse(this.accounts.admitted("new-2"));
			assertEquals(503, a.getUser("u-1").getStatusCode());
			this.accounts.available(true);
			assertTrue(this.accounts.admitted("new-2"));
			this.accounts.logout("new-2");
			assertFalse(this.accounts.admitted("new-2"));
		}
	}

	@Test void creationWithoutActivationStaysClosedAndFailedPatchCannotPartiallyActivate() throws Exception {
		try (var issuer = new LocalIssuer(this.clock)) {
			this.accounts = new AccountAuthority(this.clock, issuer.server);
			var directory = new LifecycleDirectory(issuer.server, this.accounts, this.clock);
			var auth = List.of(issuer.machine("sync-a"));
			var type = List.of("application/scim+json");
			var create = "{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:User\"],\"userName\":\"new\"}";
			var response = directory.dispatch(auth, "POST", BASE.resolve("Users"), Map.of("Content-Type", type),
					create.getBytes(StandardCharsets.UTF_8));
			assertEquals(201, response.getStatusCode());
			var before = this.accounts.user(this.north);
			assertFalse(before.active());
			var invalid = "{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:PatchOp\"],\"Operations\":["
					+ "{\"op\":\"replace\",\"path\":\"active\",\"value\":true},{\"op\":\"remove\",\"path\":\"active\"}]}";
			var result = directory.dispatch(auth, "PATCH", BASE.resolve("Users/u-1"),
					Map.of("Content-Type", type, "If-Match", List.of(before.document().getVersion().orElseThrow())),
					invalid.getBytes(StandardCharsets.UTF_8));
			assertTrue(result.getStatusCode() >= 400 && result.getStatusCode() < 500);
			assertSame(before, this.accounts.user(this.north));
			assertThrows(IllegalStateException.class, () -> this.accounts.beginLogin(this.north));
		}
	}

	@Test void twoTenantsTwoSessionsAndRestartAfterRevocation() throws Exception {
		try (var issuer = new LocalIssuer(this.clock)) {
			this.accounts = new AccountAuthority(this.clock, issuer.server);
			var a = client(issuer, issuer.machine("sync-a"));
			var b = client(issuer, issuer.machine("sync-b"));
			var created = a.postUser("sync-a", "same");
			assertEquals(201, created.getStatusCode());
			assertEquals(404, b.getUser("u-1").getStatusCode());
			assertEquals(404, b.setUserActive("u-1", false, created.getEntityTag().orElseThrow()).getStatusCode());
			assertEquals(403, client(issuer, "Bearer invalid").setUserActive("u-1", false, created.getEntityTag().orElseThrow()).getStatusCode());
			assertTrue(this.accounts.user(this.north).active());
			assertEquals(201, b.postUser("sync-a", "same").getStatusCode());
			assertEquals(404, a.getUser("absent").getStatusCode());
			var found = a.findUsersByUserName("sync-a", 1, 10);
			assertEquals(200, found.getStatusCode());
			assertTrue(new String(found.toHttpBodyWithPersonalData(),
					StandardCharsets.UTF_8).contains("\"u-1\""));
			String v1 = created.getEntityTag().orElseThrow();
			var login = this.accounts.beginLogin(this.north);
			var tokens = issuer.grant("north");
			var checked = assertInstanceOf(OAuthIssuerCallerResult.User.class, issuer.online(tokens.getAccessToken()));
			String handle = checked.getGrantValue();
			assertTrue(this.accounts.publishLogin(login, "s1", checked));
			assertTrue(this.accounts.publishLogin(login, "s2", checked));
			assertEquals(403, client(issuer, "Bearer " + tokens.getAccessToken().getValue()).getUser("u-1").getStatusCode());
			var southTicket = this.accounts.beginLogin(this.south);
			var southToken = issuer.grant("south").getAccessToken();
			assertTrue(this.accounts.publishLogin(southTicket, "s3",
					assertInstanceOf(OAuthIssuerCallerResult.User.class, issuer.online(southToken))));
			var c = DelegatedRefreshCoordinator.withOAuthClient(issuer.browser).store(this.accounts).stateSealer(issuer.sealer)
					.requestOptions(TokenRequestOptions.builder().resources(List.of(BASE)).scopes(Set.of("read")).build())
					.clock(this.clock).policyId("north-web-v1").build();
			var seed = assertInstanceOf(DelegatedRefreshSeedResult.Prepared.class, c.prepareSeedResult("family", login.generation(), tokens));
			assertTrue(this.accounts.seed("s1", seed.getChange()));
			this.now.updateAndGet(t -> t.plusSeconds(65));
			var access = assertInstanceOf(DelegatedRefreshResult.Ready.class, c.getAccessTokenResult("family", 0L, Duration.ofSeconds(10)));
			assertEquals(1, access.getGeneration());
			assertEquals(handle, assertInstanceOf(OAuthIssuerCallerResult.User.class, issuer.online(access.getAccessToken())).getGrantValue());
			var suspension = a.setUserActive("u-1", false, v1);
			assertEquals(200, suspension.getStatusCode());
			var v2 = suspension.getEntityTag().orElseThrow();
			assertNotEquals(v1, v2);
			assertEquals(412, a.setUserActive("u-1", true, v1).getStatusCode());
			assertEquals(200, a.setUserActive("u-1", false, v2).getStatusCode());
			assertEquals(503, a.setUserActive("u-1", true, v2).getStatusCode());
			assertFalse(this.accounts.admitted("s1"));
			assertFalse(this.accounts.admitted("s2"));
			assertFalse(this.accounts.publishLogin(login, "late", checked));
			assertTrue(this.accounts.admitted("s3"));
			assertInstanceOf(DelegatedRefreshResult.ReauthenticationRequired.class, c.getAccessTokenResult("family", 1L, Duration.ofSeconds(10)));
			var job = this.accounts.claim().orElseThrow();
			issuer.server.revokeGrant(job.grant());
			this.accounts = this.accounts.checkpoint();
			assertEquals(Receipt.IN_FLIGHT, this.accounts.receipt(job));
			assertTrue(this.accounts.claim().isEmpty());
			assertInstanceOf(OAuthIssuerCallerResult.Rejected.class, issuer.online(access.getAccessToken()));
			assertInstanceOf(OAuthIssuerCallerResult.User.class, issuer.online(southToken));
			this.accounts.reconcile(job);
			assertEquals(200, a.setUserActive("u-1", true, v2).getStatusCode());
			assertFalse(this.accounts.admitted("s2"));
			var next = this.accounts.beginLogin(this.north);
			assertEquals(3, next.generation());
			assertEquals(1, this.accounts.beginLogin(this.south).generation());
		}
	}
}
