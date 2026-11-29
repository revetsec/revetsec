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

package com.revetsec.oidc;

import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.oauth.DeviceAuthorization;
import org.jspecify.annotations.NonNull;
import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.util.Optional;

/**
 * User instructions and local polling state for a provider-hosted device authentication.
 * Display the user code alongside the verification URI, including when showing a QR code.
 * @since 1.1.0
 */
@ThreadSafe
public final class OidcDeviceAuthentication {
	private final @NonNull OidcClient client;
	private final @NonNull DeviceAuthorization grant;
	OidcDeviceAuthentication(@NonNull OidcClient client, @NonNull DeviceAuthorization grant) {
		this.client = client;
		this.grant = grant;
	}
	/** Returns the code for the user to enter or confirm.
	 * @return user code
	 * @since 1.1.0
	 */
	public @NonNull String getUserCode() { return this.grant.getUserCode(); }
	/** Returns the provider's user verification page.
	 * @return verification URI
	 * @since 1.1.0
	 */
	public @NonNull URI getVerificationUri() { return this.grant.getVerificationUri(); }
	/** Returns the provider's verification link containing the user code, when supplied.
	 * @return complete verification URI
	 * @since 1.1.0
	 */
	public @NonNull Optional<@NonNull URI> getVerificationUriComplete() { return this.grant.getVerificationUriComplete(); }
	/** Cancels polling and suppresses release of any pending result.
	 * @since 1.1.0
	 */
	public void cancel() { this.grant.cancel(); }
	/** Polls at most once, returning identity only after ID-token validation succeeds.
	 * @return poll outcome with a delay when polling may continue
	 * @since 1.1.0
	 */
	@CheckReturnValue
	public @NonNull OidcDevicePollResult pollResult() { return this.client.pollDevice(this.grant); }
	/** Returns a redacted description.
	 * @return a fixed description
	 * @since 1.1.0
	 */
	@Override public @NonNull String toString() { return "OidcDeviceAuthentication{instructions=<redacted>}"; }
}
