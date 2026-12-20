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

package com.revetsec.internal.jose;

import com.revetsec.jose.JoseException;

import javax.annotation.concurrent.NotThreadSafe;

/**
 * The {@link JoseException.Reason#KEY_SET} failure of a key set that lists more keys than its caller's limit, so a
 * remote source can name that limit.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@NotThreadSafe
public final class TooManyKeysFailure extends JoseFailure {
	private static final long serialVersionUID = 1L;

	TooManyKeysFailure() {
		super(JoseException.Reason.KEY_SET);
	}
}
