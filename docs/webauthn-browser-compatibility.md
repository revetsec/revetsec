# WebAuthn browser and extension compatibility

This page describes the selected browser and extension profile. It is narrower than the set
of optional WebAuthn features. A browser exposing the JSON APIs is not by itself a qualified
browser/authenticator/provider combination. The application submits native
`PublicKeyCredential.toJSON()` output without deleting extension results or rewriting signed
client/authenticator data to make a response fit.

## Credential display metadata

Successful registration exposes the credential ID, the authenticator-data AAGUID, backup eligibility, current
backup state and whether user verification was observed at registration. A zero AAGUID is returned as empty. Chrome
reports a zero AAGUID for a security key, because Revetsec requests no attestation. Under
the selected `none` attestation profile, the AAGUID is self-reported display metadata: it must not authorize a user,
select policy or establish an authenticator model. Revetsec persists these facts in its authoritative credential
record so later authentication updates preserve them.

Successful sign-in and reauthentication expose the credential's backup eligibility and the backup state committed
by that authentication. Applications should keep their own credential-management row, populate its display fields
from `WebAuthnRegistration`, refresh backup state from successful authentication/reauthentication, and own labels,
creation time and last-used time. The bounded authoritative listing remains a credential-ID operation; it does not
perform an unbounded per-credential metadata fan-out.

The active credential payload uses the version-4 format, which also records whether user verification is established,
whether the credential is only a second factor, and whether the backup eligibility of an imported credential is still
unknown. Version 2 is the permanent tombstone. Any other version is rejected
rather than silently inferred.

The removed-ID check depends on the permanent markers in this namespace. Changing namespaces or deleting all
credential rows during a reset loses those markers. Before importing after a reset, exclude every removed ID using
a current, reconciled inventory. If removal history is unavailable, have users register again. See the
[1.2.0 migration notes](../CHANGELOG.md#migration-notes).

## Credential signals

The [passkey example](../examples/passkeys-soklet/README.md) demonstrates opt-in browser signals with disposable credentials. Check for each method on `PublicKeyCredential` separately. Ignore unsupported methods and rejected promises. No signal can establish authentication or change the server's credential state.

Use `signalAllAcceptedCredentials` only for a complete, nonempty snapshot after explicit confirmation by the signed-in account. Recheck the session, account, relying party and credential revision immediately before sending. Discard a stale or partial snapshot, a failed read, a changed session or a suspended account. In particular, skip the signal on 403 or 409. Report an unknown credential only after an authoritative lookup confirms its absence. Operational errors and failed assertions do not establish absence.

## Registration modes

`WebAuthnRegistrationOptions.Builder.mode` selects one of three registrations. The mode is sealed into the pending
ceremony, so the browser cannot change it.

| Mode | Browser request | Flags that the response needs | Use |
| --- | --- | --- | --- |
| `PASSKEY` (default) | Discoverable credential, user verification required | User presence and user verification | Sign-in, reauthentication and second factor |
| `PASSKEY_UPGRADE` | The same credential with `mediation: "conditional"` and user verification preferred, after a password sign-in | None: the browser may create the passkey without asking the user | Sign-in and second factor; reauthentication after user verification is established |
| `SECURITY_KEY` | Non-discoverable credential, user verification discouraged, `security-key` hint | User presence | Second factor only |

Pass the whole request to the browser: `mediation` is a member beside `publicKey`, and
`navigator.credentials.create` needs both. Start an upgrade only when
`PublicKeyCredential.getClientCapabilities()` reports `conditionalCreate`, only after every factor of the account was
checked, and treat every failure as "no passkey was created". The browser decides whether it saves a passkey; usually its
password manager must have filled the password moments before. Where it is missing, offer an ordinary passkey
registration after the sign-in instead.

Every later use of any credential needs user presence, and sign-in and reauthentication always need user verification.
A passkey that was created without user verification still signs in, because the sign-in itself verified the user.
That first sign-in alone does not show that the same person created the passkey, so
`WebAuthnAuthentication.isUserVerificationEstablished()` returns `false` until it is established. Ask for another factor
then.

The user enters that factor in a later request, perhaps on another node. Keep the sign-in until then with
`toSealedSignIn(signIn, browserBinding)`. It returns text that opens for ten minutes after the sign-in, and only with the
same browser binding, credential namespace, RP ID and sealing key. Store it with the binding and the account in session
storage on the server, or all three in one cookie that the application seals with `StateSealer`. The text finishes
this sign-in and nothing else: no call turns it back into a `WebAuthnAuthentication`. After the other factor was verified,
call `establishUserVerificationResult` with it and with the handle of the account whose factor that was. The call refuses
another account, a removed passkey and a disabled account. After `Established`, sign in the account of that handle and no
other.

The passkey that just signed in is not another factor. After a password, call `beginSecondFactorResult` and
`completeSecondFactorResult` with the user handle; they accept every credential of the account. After a passkey sign-in,
pass the sealed sign-in instead of the handle. The request then leaves that passkey out, and the completion
refuses it with `CREDENTIAL_IS_FIRST_FACTOR`, because a browser can answer with a credential that the request did not
name. It also refuses another passkey whose own user verification is not established. Each pair completes only its own
ceremonies. If the account has no other credential, the begin method returns `CREDENTIAL_UNKNOWN`; ask for the password or
a TOTP code then.

A second-factor request names the account's credentials and the transports that the browser reported at registration
(`usb`, `nfc`, `ble`, `smart-card`, `hybrid`, `internal`). When any other name was reported, no transports are named,
so the browser offers them all.

## Credentials from another library

`WebAuthnRelyingParty.importCredentialResult` registers a credential that another WebAuthn library created for the same
RP ID, so that its user does not have to register again. The
[migration guide](https://www.revetsec.com/docs/move-passkeys-and-authenticators) maps the columns of common libraries.

Run the import as an operator's job on the application's own credential table, never on values from a request. It cannot
check that a row is true: a row with the wrong user handle gives that account to the owner of the key. It creates no
proof; the first sign-in, reauthentication or second factor does.

- **User handle:** the exact `user.id` bytes that the old system sent when it created the credential. An authenticator
  returns the handle that it was given and cannot learn another one.
- **Mode:** required. `PASSKEY` is for a discoverable credential that signed in without a password, `SECURITY_KEY` for
  one that only followed a password or is not discoverable. When the table does not say, choose `SECURITY_KEY`: it can
  never sign in alone.
- **Public key:** the COSE_Key bytes, with its members in any order. Only the three algorithms below are accepted;
  another key is rejected with `PUBLIC_KEY_NOT_SUPPORTED`.
- **Signature counter:** the normal counter rule applies from the first assertion.
- **Backup eligibility:** a recorded value must be right, because an assertion that reports another one is rejected.
  Leave it out when the old system did not record it. The first accepted assertion then sets it for good.
- **User verification:** not established, unless the old system recorded it (often as `uvInitialized`) and the job passes
  that value on.

An import only adds. A credential ID that another account has, or this account with another key or use, is rejected with
`CREDENTIAL_ALREADY_REGISTERED`, and an ID that was removed here stays removed (`CREDENTIAL_REMOVED`). The same account,
ID, key and mode returns `AlreadyPresent` and changes nothing, so a job can run again after a crash or an
`Indeterminate` result. The limit of credentials per account applies as it does to a registration.

A credential for another RP ID cannot be moved: the authenticator signs the hash of the RP ID. The import cannot see
that, so such a credential is stored, and its sign-ins are then rejected with `RELYING_PARTY_ID_MISMATCH`. The same holds
for a security key that was registered through U2F under an AppID.

## Accepted and rejected outputs

| Surface | Current profile |
| --- | --- |
| Registration `clientExtensionResults` | May be absent; otherwise an object. `credProps` may be absent; otherwise an object. `credProps.rk` may be absent; otherwise it must be `true`. An explicit `rk: false`, except for a security key registered as a second factor, or a value of another type (including `null`) for any of the three, rejects. Other members of `credProps` and results of other extensions are ignored. |
| Sign-in, reauthentication and second-factor `clientExtensionResults` | May be absent; otherwise an object. `appid` may be absent or `false`; `appid: true` or a value of another type rejects. Other results, including `credProps`, PRF, large-blob and unknown ones, are ignored. |
| Registration authenticator extension data | No ED flag, or the bounded exact CBOR map `credProtect: 1`, `2` or `3`. Other keys, extra members, invalid values or malformed CBOR reject. This does not establish authenticator model trust or replace UV. |
| Authentication authenticator extension data | ED is not supported in this profile; unexpected extension/trailing bytes reject. |
| Attestation with conveyance `none` | Only the `none` format and empty `attStmt` are accepted. Packed self-attestation is not accepted by the current parser, even if returned in response to a `none` request. |

Client extension results are unsigned: any script on the page can write them. Revetsec never uses
one as proof or permission, and the application should not either. An ignored result still counts
toward the response-body, nesting, value-count and string limits, and duplicate member names reject
wherever they appear. Challenge, exact configured origin, RP-ID hash, the UP/UV flags that the ceremony requires, COSE/algorithm and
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

Passkey registration sends `residentKey: "required"`, `requireResidentKey: true` and
`extensions: {"credProps": true}`. An authenticator that cannot create a discoverable credential
should therefore fail the ceremony in the browser. The `credProps.rk` result is the browser's report
of what was created:

| Browser result | Meaning | Registration |
| --- | --- | --- |
| `rk: true` | The browser reports a discoverable credential. | Accepted |
| `rk` absent, for example `{}`, `{"credProps":{}}` or no `clientExtensionResults` | The browser did not say whether the credential is discoverable. | Accepted |
| `rk: false` | The browser reports a credential that is not discoverable. | Accepted for `SECURITY_KEY`, which never signs in. Otherwise rejected: sign-in sends no `allowCredentials` list, so the credential could never be used |

Safari, and browsers on iPhone and iPad, do not return `rk` for a real passkey. Some other
combinations of browser, operating system and passkey provider omit it too. WebKit's virtual
authenticator does return `rk: true`, so an automated WebKit or Safari test that uses it does not show
what a real device sends. `VirtualPasskeyDevice` in the [test kit](../testkit/README.md) always returns `rk` too, when
the request asks for it. Check registration and sign-in on a real iPhone, iPad or Mac.

A successful `WebAuthnRegistration` and the stored credential record do not state whether the
credential is discoverable, and Revetsec does not report `rk` to the application. Treat a new passkey
as confirmed for sign-in after its first successful sign-in, and keep the account's other sign-in or
recovery method until then.

The `credProps.authenticatorDisplayName` member came from an older draft:
the working group [removed it in November 2024](https://github.com/w3c/webauthn/pull/2194).
The [Level 3 Recommendation's credential-properties definition](https://www.w3.org/TR/webauthn-3/#sctn-authenticator-credential-properties-extension)
defines `rk`, not that display-name member. Revetsec ignores it.
See also the standard's [JSON serialization contract](https://www.w3.org/TR/webauthn-3/#sctn-publickeycredential-tojson).

## Rejection reasons

Every `Rejected` result of registration, import, sign-in, reauthentication and second factor has a fixed
[`WebAuthnRejectionReason`](https://javadoc.revetsec.com/com/revetsec/webauthn/WebAuthnRejectionReason.html).
It names the first check that failed, in the order in which Revetsec makes them, and contains no
account handle, credential ID, challenge, origin or exception text.

Write the reason to the server log or a metric, and give the browser the same answer for every
reason. Reasons such as `CREDENTIAL_UNKNOWN`, `CREDENTIAL_REMOVED` and `ACCOUNT_DISABLED` reveal
whether a credential or an account exists. The browser response is untrusted, so a reason describes
that response; it does not prove what the user, browser or authenticator did.

An attestation format, key algorithm or extension result outside the profile above reports
`UNSUPPORTED_RESPONSE`, `rk: false` reports `CREDENTIAL_NOT_DISCOVERABLE`, and a mistyped or missing
value reports `MALFORMED_RESPONSE`. The Javadoc describes every reason.

A rejected completion writes nothing. That includes a response for another completion method, account or action
purpose: its ceremony stays pending until it expires or is completed correctly. Another request can still have consumed
the ceremony in the meantime; see [failure effects](failure-effects.md).

## Origin, binding and extension policy

A relying party accepts up to eight exact HTTPS origins on the RP host or a canonical
dot-delimited subdomain. For RP ID `example.com`, `https://login.example.com` is eligible,
but only an explicitly listed origin and port can complete a ceremony. Listing the parent does
not trust its children; listing a child does not trust its siblings, deeper children or another
port. Use lowercase ASCII DNS (punycode for internationalized names), omit the default
port, which browsers never send and the builder refuses, and configure nondefault ports explicitly. Existing aggregate pending-record byte budgets
still apply. Trusted application configuration chooses the RP ID and origins; request headers
do not choose trust. The app must control the selected registrable RP domain and each origin;
core does not perform a complete public-suffix-list lookup. This follows the standard
[RP-ID/origin relationship](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#relying-party-identifier);
exact origin verification remains a separate check. Related Origin Requests, HTTP/IP origins,
iframe/cross-origin and native-app profiles remain outside this scope.

For development on one computer, `WebAuthnRelyingParty.withLocalhostForDevelopment()` selects the RP ID `localhost`.
Only then can an allowed origin use plain HTTP, and only at the exact host `localhost`, with any port. `127.0.0.1`,
`[::1]` and subdomains of `localhost` are refused, and `withRelyingPartyId("localhost")` is refused so that a
configuration value cannot select this mode by accident. Passkeys and records made there do not work for a real RP ID.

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

The registration, sign-in, reauthentication and second-factor entry points take
[`OperationBinding`](https://javadoc.revetsec.com/com/revetsec/OperationBinding.html). WebAuthn
retains its narrower existing boundary: the emitted secret must be exactly 43 canonical unpadded
Base64URL characters decoding to 32 bytes. Generate it with `OperationBinding.fresh()` and retain
it in protected application session state: on the server, or in a cookie that the application itself
encrypts and authenticates. Restore it with `fromTrustedPersistence` only from that state. Do not turn
a plain browser cookie or other request value into a carrier; compare request material to the
retained session and pass the retained carrier. The carrier correlates credential work only. It is not identity,
permission, freshness, uniqueness or a one-use action grant; the application still checks its
current session/account/purpose and atomically consumes its own pending action.

Packed attestation under conveyance `none`, platform/synced credentials, conditional sign-in and
conditional create are unproven for this profile. Using the result of any further client extension, rather than
ignoring it, would require its own bounded grammar, trust meaning, malformed/duplicate/oversized
handling, and signature and store-mutation controls.

Compatibility with a particular browser, physical key, platform authenticator or synced provider
is not established by this page. Test the combinations your users rely on; the
[reproducible browser harness](../verification/webauthn-browser-extensions/README.md) shows one
way to exercise native browser responses against the relying-party operations.
