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

package com.revetsec.webauthn;

import javax.annotation.concurrent.Immutable;

/** What kind of credential a registration asks the browser for, and which checks its response must pass. The mode is
 * sealed into the pending registration, so the browser cannot change it.
 * @since 1.2.0 */
@Immutable
public enum WebAuthnRegistrationMode {
    /** A passkey that the user agrees to create. The response must show that the user was present and verified. */
    PASSKEY,
    /** A passkey that the browser may create without asking, after a sign-in with a password that its password manager
     * filled in. The response may show neither user presence nor user verification. Start this registration only after
     * the user completed every factor of the account, because the new passkey alone can sign in. Tell the account owner
     * about the new passkey, because the browser may not have shown anything. */
    PASSKEY_UPGRADE,
    /** A security key that only serves as a second factor after a password. The response must show that the user was
     * present. The credential can never complete a passkey sign-in or a reauthentication. */
    SECURITY_KEY
}
