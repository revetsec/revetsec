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

package com.revetsec.oauth;

import javax.annotation.concurrent.Immutable;

/**
 * An OAuth endpoint category used in redacted observer events.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@Immutable
public enum OAuthEndpoint {
	/** Browser authorization endpoint. */ AUTHORIZATION,
	/** Authorization-server metadata endpoint. */ METADATA,
	/** Token endpoint. */ TOKEN,
	/** Token revocation endpoint. */ REVOCATION,
	/** OpenID Connect UserInfo endpoint. */ USERINFO,
	/** Token introspection endpoint. */ INTROSPECTION,
	/** Browser RP-Initiated Logout endpoint; preparing its request is separate from server-side HTTP. */ END_SESSION,
	/** RFC 8628 device authorization endpoint.
	 * @since 1.1.0
	 */ DEVICE_AUTHORIZATION,
	/** RFC 9126 pushed authorization request endpoint.
	 * @since 1.1.0
	 */ PUSHED_AUTHORIZATION
}
