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
import org.jspecify.annotations.Nullable;
import com.revetsec.json.*;
import com.revetsec.oauth.*;
import com.revetsec.oauth.server.OAuthAuthorizationServer;
import com.revetsec.oauth.server.OAuthIssuerCallerResult;
import com.revetsec.scim.*;
import example.lifecycle.AccountAuthority.Account;
import example.lifecycle.AccountAuthority.User;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.*;

/** Two tenants with one local ID each. The issuer instance is fixed for this resource. */
final class LifecycleDirectory {
	static final URI BASE = URI.create("https://api.example/scim/v2/");
	static final String USERS = BASE.resolve("Users").getRawPath();
	static final String RESOURCE = BASE.toString();
	static final String WRITE = "scim.write";
	private static final ScimResourceType USER = ScimResourceType.userInstance();
	private static final Map<String, String> TENANTS = Map.of("sync-a", "north", "sync-b", "south");
	private static final Set<String> CREATE = Set.of("userName", "externalId", "active");
	private static final Set<String> STATUS = Set.of("active");
	private final OAuthAuthorizationServer issuer;
	private final AccountAuthority authority;
	private final Clock clock;
	private static final ScimServiceProvider PROVIDER = ScimServiceProvider.builder().baseUri(BASE).resourceTypes(List.of(USER))
			.serviceProviderConfig(ScimServiceProviderConfig.builder().filterSupported(true).patchSupported(true).etagSupported(true).build())
			.filterPolicies(Map.of(USER, ScimFilterPolicy.builder()
					.allowedComparisons(Map.of("userName", Set.of(ScimComparisonOperator.EQ))).build()))
			.stringMatching((path, definition, op, value, literal) -> op == ScimComparisonOperator.EQ
					&& value.matches("[ -~]+") && literal.matches("[ -~]+")
					? ScimStringMatchResult.fromMatched(value.equalsIgnoreCase(literal)) : ScimStringMatchResult.unsupportedInstance()).build();

	LifecycleDirectory(@NonNull OAuthAuthorizationServer issuer, @NonNull AccountAuthority authority, @NonNull Clock clock) {
		this.issuer = issuer;
		this.authority = authority;
		this.clock = clock;
	}

	private static boolean allowed(@NonNull Set<@NonNull ScimAttributePath> paths, @NonNull Set<@NonNull String> fields) {
		return paths.stream().allMatch(p -> p.getSchemaId().isEmpty() && p.getSubAttributeName().isEmpty()
				&& fields.contains(p.getAttributeName()));
	}

	private static @NonNull List<@NonNull String> values(@NonNull Map<@NonNull String, @NonNull List<@NonNull String>> fields, @NonNull String name) {
		return fields.entrySet().stream().filter(e -> e.getKey().equalsIgnoreCase(name)).flatMap(e -> e.getValue().stream()).toList();
	}

	@NonNull ScimResponse dispatch(@NonNull List<@NonNull String> authorization, @NonNull String method, @NonNull URI target, @NonNull Map<@NonNull String,@NonNull List<@NonNull String>> headers, byte @NonNull [] body) {
		try {
			if (!target.isAbsolute() || !target.getScheme().equals(BASE.getScheme())
					|| !BASE.getRawAuthority().equals(target.getRawAuthority()) || target.getRawFragment() != null)
				return error(ScimError.notFoundInstance());
			var token = BearerToken.fromAuthorizationHeaderValuesResult(authorization);
			if (!(token instanceof BearerTokenResult.Present present)) return error(ScimError.unauthenticatedInstance());
			var checked = this.issuer.validateCallerResult(present.getToken(), RESOURCE);
			if (!(checked instanceof OAuthIssuerCallerResult.Client client)) return error(ScimError.forbiddenInstance());
			String tenant = TENANTS.get(client.getClientId());
			if (tenant == null || !client.getResource().equals(RESOURCE) || !client.getScopes().contains(WRITE))
				return error(ScimError.forbiddenInstance());
			var account = new Account(tenant, "u-1");
			synchronized (this.authority) {
				if (!this.authority.available()) return error(ScimError.unavailableInstance());
				if (!this.clock.instant().isBefore(client.getExpiresAt())) return error(ScimError.unauthenticatedInstance());
				var user = this.authority.user(account);
				boolean collection = USERS.equals(target.getRawPath());
				if (!collection && (!target.getRawPath().equals(USERS + "/" + account.id()) || user == null))
					return error(ScimError.notFoundInstance());
				if (method.equals("GET") && collection) return list(user, Objects.requireNonNullElse(target.getRawQuery(), ""));
				if (target.getRawQuery() != null) return error(ScimError.invalidSyntaxInstance());
				var selection = ((ScimAttributeSelectionResult.Succeeded) PROVIDER.parseAttributeSelectionResult(USER, ""))
						.getAttributeSelection();
				if (!collection && method.equals("GET")) return prepared(PROVIDER.resourceResponseResult(user.document(), selection));
				var types = values(headers, "Content-Type");
				ScimResource candidate;
				Set<ScimAttributePath> supplied;
				if (collection && method.equals("POST")) {
					if (user != null) return error(ScimError.uniquenessInstance());
					var result = PROVIDER.parseResourceResult(USER, types, body);
					if (result instanceof ScimResourceParseResult.Rejected bad) return error(bad.getError());
					var input = (ScimResourceParseResult.Succeeded) result;
					candidate = input.getResource();
					supplied = input.getSuppliedAttributePaths();
					if (!allowed(supplied, CREATE) || !ScimUser.fromResource(candidate).getUserName().matches("[!-~]+"))
						return error(ScimError.forbiddenInstance());
				} else if (!collection && method.equals("PATCH")) {
					var version = values(headers, "If-Match");
					var match = PROVIDER.checkIfMatchResult(version, user.document());
					if (match instanceof ScimIfMatchResult.Rejected bad) return error(bad.getError());
					if (!version.equals(List.of(user.document().getVersion().orElseThrow()))) return error(ScimError.preconditionFailedInstance());
					var parsed = PROVIDER.parsePatchRequestResult(USER, types, body);
					if (parsed instanceof ScimPatchParseResult.Rejected bad) return error(bad.getError());
					var patch = ((ScimPatchParseResult.Succeeded) parsed).getPatchRequest();
					supplied = patch.getSuppliedAttributePaths();
					if (!allowed(supplied, STATUS) || !allowed(patch.getRequestedAttributePaths(), STATUS))
						return error(ScimError.forbiddenInstance());
					var applied = PROVIDER.applyPatchResult(user.document(), patch);
					if (applied instanceof ScimPatchApplicationResult.Rejected bad) return error(bad.getError());
					var change = ((ScimPatchApplicationResult.Succeeded) applied).getPatchResult();
					if (!allowed(change.getModifiedAttributePaths(), STATUS)) return error(ScimError.forbiddenInstance());
					candidate = change.getResource();
					if (ScimUser.fromResource(candidate).isActive().isEmpty()) return error(ScimError.mutabilityInstance());
				} else return error(ScimError.methodNotAllowedInstance());

				boolean active = ScimUser.fromResource(candidate).isActive().orElse(false);
				if (active && !this.authority.clean(account)) return error(ScimError.unavailableInstance());
				boolean same = user != null && user.active() == active;
				long version = user == null ? 1 : same ? user.version() : Math.incrementExact(user.version());
				long generation = user == null ? 1 : same ? user.generation() : Math.incrementExact(user.generation());
				var now = this.clock.instant();
				var document = same ? user.document() : metadata(candidate, account.id(), version,
						user == null ? now : user.document().getCreated().orElseThrow(), now);
				var response = user == null ? PROVIDER.createdResponseResult(document, supplied, selection)
						: PROVIDER.patchResponseResult(document, supplied, selection);
				if (!(response instanceof ScimResponseResult.Prepared ready)) return prepared(response);
				if (!this.clock.instant().isBefore(client.getExpiresAt())) return error(ScimError.unauthenticatedInstance());
				if (!same) this.authority.publish(account, new User(document, version, generation, active));
				return ready.getResponse();
			}
		} catch (RuntimeException unavailable) { return error(ScimError.unavailableInstance()); }
	}

	private @NonNull ScimResource metadata(@NonNull ScimResource candidate, @NonNull String id, long version, @NonNull Instant created, @NonNull Instant now) {
		var meta = JsonObject.builder().put("resourceType", USER.getName()).put("created", created.toString())
				.put("lastModified", now.toString()).put("version", "W/\"" + version + "\"")
				.put("location", PROVIDER.resourceLocationFor(USER, id).toString()).build();
		var document = new LinkedHashMap<>(candidate.getDocument().getMembers());
		document.put("id", JsonString.fromValue(id));
		document.put("meta", meta);
		return candidate.copy().document(JsonObject.fromMembers(document)).finish();
	}

	private @NonNull ScimResponse list(@Nullable User user, @NonNull String query) {
		var parsed = PROVIDER.parseQueryResult(USER, query);
		if (parsed instanceof ScimQueryParseResult.Rejected bad) return error(bad.getError());
		var plan = ((ScimQueryParseResult.Succeeded) parsed).getQuery();
		boolean match = user != null;
		if (match && plan.getFilter().isPresent()) {
			var result = ScimFilterEvaluator.fromServiceProvider(PROVIDER).evaluateResult(user.document(), plan.getFilter().orElseThrow());
			if (result instanceof ScimFilterEvaluationResult.Rejected bad) return error(bad.getError());
			match = ((ScimFilterEvaluationResult.Succeeded) result).isMatched();
		}
		boolean show = match && plan.getStartIndex().orElse(1L) == 1 && plan.getCount() > 0;
		return prepared(PROVIDER.listResponseResult(ScimListPage.withQuery(plan).totalResults(match ? 1L : 0L)
				.resources(show ? List.of(user.document()) : List.of()).build()));
	}

	private @NonNull ScimResponse prepared(@NonNull ScimResponseResult result) {
		return result instanceof ScimResponseResult.Prepared ok ? ok.getResponse() : error(((ScimResponseResult.Rejected) result).getError());
	}
	private @NonNull ScimResponse error(@NonNull ScimError error) { return PROVIDER.errorResponse(error); }
}
