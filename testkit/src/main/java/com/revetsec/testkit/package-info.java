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

/**
 * Stand-ins for the systems that an application meets through Revetsec, for use in that application's tests.
 * {@link com.revetsec.testkit.FakeOidcProvider} is an OpenID provider that answers in memory: the application keeps its
 * real issuer, its production settings and its own clients and validators, and receives a different
 * {@link java.net.http.HttpClient}. {@link com.revetsec.testkit.VirtualPasskeyDevice} is a browser on one origin with one
 * device that keeps passkeys: it answers the JSON that the application sends to its page script.
 * <p>
 * Nothing in Revetsec is replaced or skipped. The stand-ins send signed messages, and the application's own clients,
 * validators and relying party check them and create the proofs. Keep this package out of production code: give it test
 * scope, pass the {@code HttpClient} through a constructor, and never add a configuration setting that selects a fake
 * provider.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@NullMarked
package com.revetsec.testkit;

import org.jspecify.annotations.NullMarked;
