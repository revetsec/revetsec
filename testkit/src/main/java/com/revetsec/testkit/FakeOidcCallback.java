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
import java.net.URI;
import java.util.Optional;

/**
 * The request that a browser brings to the application's callback route after it leaves the provider's login page.
 * {@link FakeOidcProvider#approve} and {@link FakeOidcProvider#reject} create it.
 * <p>
 * Send it to your own route. For a query callback, request {@link #getUri()}. When {@link #getFormBody()} is present,
 * the application asked for {@code form_post}: POST that body to {@link #getUri()} with the content type
 * {@code application/x-www-form-urlencoded}. Keep the cookies from the login request, as a browser does.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@Immutable
public final class FakeOidcCallback {
	private final @NonNull URI uri;
	private final @Nullable String formBody;

	private FakeOidcCallback(@NonNull URI uri, @Nullable String formBody) {
		this.uri = uri;
		this.formBody = formBody;
	}

	static @NonNull FakeOidcCallback fromQuery(@NonNull URI redirectUri, @NonNull String parameters) {
		String separator = redirectUri.getRawQuery() == null ? "?" : redirectUri.getRawQuery().isEmpty() ? "" : "&";
		return new FakeOidcCallback(URI.create(redirectUri + separator + parameters), null);
	}

	static @NonNull FakeOidcCallback fromFormPost(@NonNull URI redirectUri, @NonNull String parameters) {
		return new FakeOidcCallback(redirectUri, parameters);
	}

	/**
	 * Returns the address the browser requests: the application's redirect URI, with the response parameters in its
	 * query unless the application asked for {@code form_post}.
	 *
	 * @return the callback address, which carries a one-time code; keep it out of logs
	 * @since 1.2.0
	 */
	public @NonNull URI getUri() {
		return this.uri;
	}

	/**
	 * Returns the body the browser posts when the application asked for {@code form_post}.
	 *
	 * @return the {@code application/x-www-form-urlencoded} body, or empty for a query callback
	 * @since 1.2.0
	 */
	public @NonNull Optional<@NonNull String> getFormBody() {
		return Optional.ofNullable(this.formBody);
	}

	/**
	 * Describes this callback without its address or parameters.
	 *
	 * @return the redacted description
	 * @since 1.2.0
	 */
	@Override
	public @NonNull String toString() {
		return "FakeOidcCallback{<redacted>}";
	}
}
