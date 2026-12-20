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

package com.revetsec.scim;

import javax.annotation.concurrent.Immutable;

/** A supported ordered SCIM PATCH operation.
 * @since 1.0.0
 */
@Immutable
public enum ScimPatchOperationType {
    /** Adds or merges the supplied value. */
    ADD,
    /** Removes the selected attribute or values. */
    REMOVE,
    /** Replaces the targeted value. A complex attribute keeps the sub-attributes that the supplied object omits. A
     * path that ends at a value filter, such as {@code addresses[type eq "work"]}, replaces each matching value as a
     * whole. Of the old value, only these stay: read-only and immutable sub-attributes, and an omitted sub-attribute
     * that the filter fixes by equality, here {@code type}. */
    REPLACE
}
