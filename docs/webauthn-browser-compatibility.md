# WebAuthn browser and extension compatibility

This page describes the selected browser and extension profile. It is narrower than the set
of optional WebAuthn features. A browser exposing the JSON APIs is not by itself a qualified
browser/authenticator/provider combination. The application submits native
`PublicKeyCredential.toJSON()` output without deleting extension results or rewriting signed
client/authenticator data to make a response fit.

## Credential display metadata

Successful registration exposes the credential ID, the authenticator-data AAGUID, backup eligibility, current
backup state and whether user verification was observed at registration. A zero AAGUID is returned as empty. Under
the selected `none` attestation profile, the AAGUID is self-reported display metadata: it must not authorize a user,
select policy or establish an authenticator model. Revetsec persists these facts in its authoritative credential
record so later authentication updates preserve them.

Successful sign-in and reauthentication expose the credential's backup eligibility and the backup state committed
by that authentication. Applications should keep their own credential-management row, populate its display fields
from `WebAuthnRegistration`, refresh backup state from successful authentication/reauthentication, and own labels,
creation time and last-used time. The bounded authoritative listing remains a credential-ID operation; it does not
perform an unbounded per-credential metadata fan-out.

The active credential payload uses the version-3 format, and version 2 is the permanent tombstone. Any other version
is rejected rather than silently inferred.

## Accepted and rejected outputs

| Surface | Current profile |
| --- | --- |
| Registration `clientExtensionResults` | May be absent; otherwise an object. `credProps` may be absent; otherwise an object. `credProps.rk` may be absent; otherwise it must be `true`. An explicit `rk: false`, or a value of another type (including `null`) for any of the three, rejects. Other members of `credProps` and results of other extensions are ignored. |
| Sign-in and reauthentication `clientExtensionResults` | May be absent; otherwise an object. `appid` may be absent or `false`; `appid: true` or a value of another type rejects. Other results, including `credProps`, PRF, large-blob and unknown ones, are ignored. |
| Registration authenticator extension data | No ED flag, or the bounded exact CBOR map `credProtect: 1`, `2` or `3`. Other keys, extra members, invalid values or malformed CBOR reject. This does not establish authenticator model trust or replace UV. |
| Authentication authenticator extension data | ED is not supported in this profile; unexpected extension/trailing bytes reject. |
| Attestation with conveyance `none` | Only the `none` format and empty `attStmt` are accepted. Packed self-attestation is not accepted by the current parser, even if returned in response to a `none` request. |

Client extension results are unsigned: any script on the page can write them. Revetsec never uses
one as proof or permission, and the application should not either. An ignored result still counts
toward the response-body, nesting, value-count and string limits, and duplicate member names reject
wherever they appear. Challenge, exact configured origin, RP-ID hash, UP/UV, COSE/algorithm and
authoritative commit/signature checks are unaffected by these results. A rejected extension result
leaves the original ceremony usable and stored credential/counter state unchanged.

Revetsec does not request the `appid` extension, which lets a security key registered through the
older U2F API sign in under its AppID. Safari can still add `appid: false` for a hardware security
key, so that value is accepted. An assertion made for an AppID is signed over the AppID's hash
instead of the RP ID's hash and is rejected for that reason, whatever `appid` says.

Registration requests the COSE algorithms -7 (ES256), -8 (EdDSA with Ed25519) and -257
(RS256), in that order, and verification accepts only those three. All three are classical
signature algorithms; an ML-DSA credential is refused. See the
[post-quantum guide](post-quantum.md).

## Discoverable credentials and `credProps.rk`

Registration sends `residentKey: "required"`, `requireResidentKey: true` and
`extensions: {"credProps": true}`. An authenticator that cannot create a discoverable credential
should therefore fail the ceremony in the browser. The `credProps.rk` result is the browser's report
of what was created:

| Browser result | Meaning | Registration |
| --- | --- | --- |
| `rk: true` | The browser reports a discoverable credential. | Accepted |
| `rk` absent, for example `{}`, `{"credProps":{}}` or no `clientExtensionResults` | The browser did not say whether the credential is discoverable. | Accepted |
| `rk: false` | The browser reports a credential that is not discoverable. | Rejected: sign-in sends no `allowCredentials` list, so the credential could never be used |

Safari, and browsers on iPhone and iPad, do not return `rk` for a real passkey. Some other
combinations of browser, operating system and passkey provider omit it too. WebKit's virtual
authenticator does return `rk: true`, so an automated WebKit or Safari test that uses it does not show
what a real device sends. Check registration and sign-in on a real iPhone, iPad or Mac.

A successful `WebAuthnRegistration` and the stored credential record do not state whether the
credential is discoverable, and Revetsec does not report `rk` to the application. Treat a new passkey
as confirmed for sign-in after its first successful sign-in, and keep the account's other sign-in or
recovery method until then.

The `credProps.authenticatorDisplayName` member came from an older draft:
the working group [removed it in November 2024](https://github.com/w3c/webauthn/pull/2194).
The [Level 3 Recommendation's credential-properties definition](https://www.w3.org/TR/webauthn-3/#sctn-authenticator-credential-properties-extension)
defines `rk`, not that display-name member. Revetsec ignores it.
See also the standard's [JSON serialization contract](https://www.w3.org/TR/webauthn-3/#sctn-publickeycredential-tojson).

## Origin, binding and extension policy

A relying party accepts up to eight exact HTTPS origins on the RP host or a canonical
dot-delimited subdomain. For RP ID `example.com`, `https://login.example.com` is eligible,
but only an explicitly listed origin and port can complete a ceremony. Listing the parent does
not trust its children; listing a child does not trust its siblings, deeper children or another
port. Use lowercase ASCII DNS (punycode for internationalized names), omit the default HTTPS
port and configure nondefault ports explicitly. Existing aggregate pending-record byte budgets
still apply. Trusted application configuration chooses the RP ID and origins; request headers
do not choose trust. The app must control the selected registrable RP domain and each origin;
core does not perform a complete public-suffix-list lookup. This follows the standard
[RP-ID/origin relationship](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#relying-party-identifier);
exact origin verification remains a separate check. Related Origin Requests, HTTP/IP origins,
iframe/cross-origin and native-app profiles remain outside this scope.

Before constructing the relying party, `WebAuthnRelyingParty.Builder.configurationDiagnostics()`
can report every missing required setting as fixed, redacted codes. See
[builder configuration diagnostics](builder-diagnostics.md) for its construction-only scope; an
empty result does not verify browser compatibility, authenticator behavior or deployment readiness.

Update all participating readers before enabling child-origin configuration: the existing WAR2
codec format is unchanged, but older readers reject child-origin pending records. Existing
ceremonies keep their sealed origin snapshot; changing configuration does not retroactively add
or remove their origins. Coordinate configuration changes and pending-ceremony expiry accordingly.
No credential format, storage address or RP-ID hash changes, and no credential migration or
re-enrollment is required by this origin-policy change. Keep the same RP ID to retain that scope.

The six registration, sign-in and checked-reauthentication entry points take
[`OperationBinding`](https://javadoc.revetsec.com/com/revetsec/OperationBinding.html). WebAuthn
retains its narrower existing boundary: the emitted secret must be exactly 43 canonical unpadded
Base64URL characters decoding to 32 bytes. Generate it with `OperationBinding.fresh()` and retain
it in protected application session state. Do not turn a browser cookie or other request value
into a carrier with `fromTrustedPersistence`; compare request material to the retained session and
pass the retained carrier. The carrier correlates credential work only. It is not identity,
permission, freshness, uniqueness or a one-use action grant; the application still checks its
current session/account/purpose and atomically consumes its own pending action.

Packed attestation under conveyance `none`, platform/synced credentials and conditional sign-in
are unproven for this profile. Using the result of any further client extension, rather than
ignoring it, would require its own bounded grammar, trust meaning, malformed/duplicate/oversized
handling, and signature and store-mutation controls.

Compatibility with a particular browser, physical key, platform authenticator or synced provider
is not established by this page. Test the combinations your users rely on; the
[reproducible browser harness](../verification/webauthn-browser-extensions/README.md) shows one
way to exercise native browser responses against the relying-party operations.
