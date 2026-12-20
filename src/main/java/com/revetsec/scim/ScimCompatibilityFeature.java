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

/**
 * Explicit SCIM compatibility relaxations; no feature is selected from request content.
 *
 * @since 1.0.0
 */
@Immutable
public enum ScimCompatibilityFeature {
    /** Accept ASCII case variants of PATCH operation names. */
    PATCH_OPERATION_NAME_CASE_INSENSITIVE,
    /** Accept the strings {@code true} and {@code false}, in any ASCII letter case, only where the schema type is
     * Boolean: in resource and PATCH values, PATCH value selectors and filters. Every other string is still refused,
     * including an empty string and one with surrounding whitespace. */
    BOOLEAN_STRINGS,
    /** Accept reviewed member-removal value shapes. */
    PATCH_REMOVE_WITH_VALUE,
    /** Let a PATCH add or replace create the value that its path names when no existing value matches. The path must
     * be {@code emails[type eq "..."].value}, {@code phoneNumbers[type eq "..."].value}, or
     * {@code addresses[type eq "..."]} followed by {@code formatted}, {@code streetAddress}, {@code locality},
     * {@code region}, {@code postalCode} or {@code country}, on the built-in User schema, and the supplied value must
     * be a nonempty string. No other attribute, selector or sub-attribute creates a value, and remove never does. */
    PATCH_VALUE_PATH_UPSERT,
    /** Accept dotted or qualified keys in reviewed PATCH objects. */
    PATCH_VALUE_OBJECT_ATTRIBUTE_PATHS,
    /** Rewrite a filtered suffix to a same-element predicate. */
    FILTER_VALUE_PATH_SUB_ATTRIBUTE_COMPARISON,
    /** Infer registered extension declarations from present values. */
    INFER_MISSING_EXTENSION_SCHEMAS,
    /** Ignore unknown schema declarations without admitting unknown attributes. */
    IGNORE_UNDECLARED_SCHEMA_URIS,
    /** Accept other shapes of the {@code manager} attribute of the standard Enterprise User extension, in resource and
     * PATCH values:
     * <ul>
     * <li>the manager's id as a string, read as a manager object with that {@code value};</li>
     * <li>an array that holds exactly one manager object, read as that object;</li>
     * <li>an empty string, or a manager object whose {@code value} is an empty string and whose other members are
     * empty strings or null, read as null: it removes the manager.</li>
     * </ul>
     * A PATCH path may also be {@code manager} alone, when the core schema and the other registered extensions define
     * no attribute of that name. Requested paths, operations and stored values use the qualified name and the ordinary
     * object. No other attribute, such as {@code roles}, {@code entitlements} or {@code members}, accepts these shapes.
     * Included in the Microsoft Entra ID preset.
     * @since 1.2.0 */
    ENTERPRISE_MANAGER_SHAPES,
    /** Ignore the undeclared sub-attribute {@code displayName} of a {@code roles} value on the standard User schema.
     * Its value must be a string or null, and the same role must have a nonempty {@code value}, which is what names
     * the role. The declared sub-attributes, including {@code display}, are kept as sent, and a path or selector that
     * names {@code roles.displayName} is still refused. Included in the Microsoft Entra ID preset.
     * @since 1.2.0 */
    ROLE_DISPLAY_NAME_IGNORED,
    /** Ignore a null at the top level of a create or replacement body when its name is that of an attribute of a
     * registered extension of the resource type, such as {@code "department": null} for the Enterprise User
     * extension. Null means that the attribute has no value, so the member changes nothing. A value other than null
     * is still refused there, as are unknown names, nulls inside a complex value and PATCH values without a path.
     * Included in the Microsoft Entra ID preset.
     * @since 1.2.0 */
    TOP_LEVEL_EXTENSION_NULLS_IGNORED,
    /** Drop unknown attributes while preserving known-attribute rules. */
    IGNORE_UNKNOWN_ATTRIBUTES,
    /** Ignore an identical current id in reviewed no-path PATCH objects. */
    PATCH_READ_ONLY_ID_ECHO,
    /** Accept an exact registered extension schema URI as a whole-extension PATCH object target.
     * This profile is opt-in and is absent from the strict, Microsoft Entra ID and Okta presets. */
    PATCH_EXTENSION_SCHEMA_ROOT,
    /** Ignore only supplied display in standard Group member object merges; preserve server metadata.
     * Membership reduction ignores the same field instead of requiring full evaluation.
     * Direct read-only writes and other protected fields remain refused. Included in the Okta preset. */
    PATCH_GROUP_MEMBER_DISPLAY_IGNORED
}
