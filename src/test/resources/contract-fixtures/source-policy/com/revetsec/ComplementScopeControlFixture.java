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

package com.revetsec;

import java.util.EnumSet;
import java.util.Set;

/**
 * Control: algorithm-set-complement covers only jose, internal.jose, oauth and oidc, so a complement of another enum
 * set in the root package, such as the outbound URI policy's host classes, is not reported.
 */
final class ComplementScopeControlFixture {
	enum HostClass {
		HOSTNAME,
		LOOPBACK,
		OTHER_ADDRESS
	}

	Set<HostClass> controls() {
		return EnumSet.complementOf(EnumSet.of(HostClass.HOSTNAME, HostClass.OTHER_ADDRESS));
	}
}
