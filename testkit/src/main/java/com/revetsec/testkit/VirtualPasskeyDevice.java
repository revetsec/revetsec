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

package com.revetsec.testkit;

import com.google.errorprone.annotations.CanIgnoreReturnValue;
import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.OperationBinding;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import com.revetsec.webauthn.WebAuthnAuthentication;
import com.revetsec.webauthn.WebAuthnAuthenticationRequestResult;
import com.revetsec.webauthn.WebAuthnAuthenticationResult;
import com.revetsec.webauthn.WebAuthnBrowserRequest;
import com.revetsec.webauthn.WebAuthnReauthentication;
import com.revetsec.webauthn.WebAuthnReauthenticationResult;
import com.revetsec.webauthn.WebAuthnRegistration;
import com.revetsec.webauthn.WebAuthnRegistrationOptions;
import com.revetsec.webauthn.WebAuthnRegistrationRequestResult;
import com.revetsec.webauthn.WebAuthnRegistrationResult;
import com.revetsec.webauthn.WebAuthnRejectionReason;
import com.revetsec.webauthn.WebAuthnRelyingParty;
import com.revetsec.webauthn.WebAuthnSecondFactor;
import com.revetsec.webauthn.WebAuthnSecondFactorResult;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.Immutable;
import javax.annotation.concurrent.NotThreadSafe;
import javax.annotation.concurrent.ThreadSafe;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static java.util.Objects.requireNonNull;

/**
 * A browser on one origin, together with the one device that keeps its user's passkeys. A test passes it the JSON that
 * your server sends to your page script, and sends the returned JSON to your server, as the script does. Your own
 * {@link WebAuthnRelyingParty} then checks a real signature.
 * <pre>{@code VirtualPasskeyDevice device = VirtualPasskeyDevice.fromOrigin("https://app.example.com");
 * String created = device.create(app.post("/passkeys/register/begin").body());
 * assertEquals(200, app.post("/passkeys/register/complete", created).status());}</pre>
 * <p>
 * Without {@link Builder#securityKey}, the device is a password manager that syncs its passkeys: every passkey can sign
 * in without a user name, the signature counter stays zero, and it can save a passkey without a prompt. A security key
 * is a separate device that counts its signatures. It stores a passkey that can sign in alone only when the options ask
 * for it, and otherwise a credential that works only when the request names it.
 * <p>
 * <strong>The user always agrees.</strong> The device confirms presence at every prompt, and verifies the user unless
 * the options discourage it. If several passkeys fit a request, it uses the newest one. Give each user of a test an own
 * device.
 * <p>
 * <strong>Browser refusals.</strong> {@link #create} and {@link #get} refuse options as a browser does, for example the
 * relying party ID of another site, a missing member or a member of the wrong type. They throw an
 * {@link IllegalStateException} whose message starts with the name of the browser's error, such as
 * {@code NotAllowedError}. Nothing reaches your server then. A test that expects your server to refuse an answer can
 * change the options before it passes them on, as a hostile page could, or change the returned JSON. The device ignores
 * {@code timeout}, {@code attestationFormats} and every extension input except {@code credProps} in {@code create}, so it
 * accepts values there that a browser refuses.
 * <p>
 * <strong>For tests only.</strong> A passing test does not prove that every browser accepts your page. The device runs
 * none of your JavaScript, creates only ES256 keys without attestation, always reports whether a new passkey can sign in
 * alone (Safari does not), and cannot know public suffixes: it accepts the relying party ID {@code co.uk}, which a
 * browser refuses. Try registration and sign-in on real devices too.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@ThreadSafe
public final class VirtualPasskeyDevice {
	/**
	 * The most passkeys that one device keeps.
	 *
	 * @since 1.2.0
	 */
	public static final @NonNull Integer MAXIMUM_PASSKEYS = 100;

	private static final int USER_PRESENT = 0x01;
	private static final int USER_VERIFIED = 0x04;
	private static final int SYNCED = 0x08 | 0x10; // Backup eligible and backed up.
	private static final int CREDENTIAL_INCLUDED = 0x40;
	private static final long ES256 = -7;
	private static final int P256_COORDINATE_LENGTH = 32;
	private static final int MAXIMUM_USER_HANDLE_LENGTH = 64;

	private final @NonNull String origin;
	private final @NonNull String host;
	private final boolean securityKey;
	private final @NonNull UUID aaguid;
	private final @NonNull List<@NonNull String> transports;
	private final @NonNull SecureRandom random = new SecureRandom();

	private final @NonNull ReentrantLock lock = new ReentrantLock();
	// The two fields below are guarded by lock.
	private final @NonNull List<@NonNull Passkey> passkeys = new ArrayList<>(); // Newest last.
	private int signatureCounter;

	/**
	 * Starts a device whose browser shows a page of your application.
	 *
	 * @param origin the page's origin as browsers send it: {@code https://}, a lowercase domain name and any port other
	 *               than 443, or {@code http://localhost} with any port
	 * @return a new builder
	 * @throws NullPointerException     if {@code origin} is {@code null}
	 * @throws IllegalArgumentException if {@code origin} is another value; browsers offer no passkeys there
	 * @since 1.2.0
	 */
	public static @NonNull Builder withOrigin(@NonNull String origin) {
		return new Builder(origin);
	}

	/**
	 * Returns a device with every default: it syncs its passkeys and reports no AAGUID.
	 *
	 * @param origin the page's origin, as in {@link #withOrigin}
	 * @return a device without passkeys
	 * @throws NullPointerException     if {@code origin} is {@code null}
	 * @throws IllegalArgumentException if {@code origin} is refused as in {@link #withOrigin}
	 * @since 1.2.0
	 */
	public static @NonNull VirtualPasskeyDevice fromOrigin(@NonNull String origin) {
		return withOrigin(origin).build();
	}

	private VirtualPasskeyDevice(@NonNull Builder builder) {
		this.origin = builder.origin;
		this.host = builder.host;
		this.securityKey = builder.securityKey;
		this.aaguid = builder.aaguid;
		this.transports = this.securityKey ? List.of("nfc", "usb") : List.of("hybrid", "internal");
	}

	/**
	 * Creates a passkey, as {@code navigator.credentials.create()} does, and returns the credential's {@code toJSON()}
	 * text.
	 * <p>
	 * With {@code "mediation": "conditional"}, the device saves the passkey as if it had just filled in the user's
	 * password: without a prompt, so it reports neither user presence nor user verification. A security key cannot do
	 * that. A passkey that can sign in alone replaces an older one of the same account on the device.
	 *
	 * @param optionsJson the text your server sends, either {@link WebAuthnBrowserRequest#getJson()} or another object
	 *                    with a {@code publicKey} member, or the {@code publicKey} options alone; other members are
	 *                    ignored
	 * @return the JSON text for your server
	 * @throws NullPointerException     if {@code optionsJson} is {@code null}
	 * @throws IllegalArgumentException if {@code optionsJson} is not a JSON object, has more than 65,536 characters or is
	 *                                  nested more than 32 levels deep
	 * @throws IllegalStateException    if a browser or this device would refuse the options, for example with
	 *                                  {@code SecurityError} for the relying party ID of another site and
	 *                                  {@code InvalidStateError} for a device that already has a passkey of the account;
	 *                                  or if the device holds {@link #MAXIMUM_PASSKEYS 100} passkeys
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull String create(@NonNull String optionsJson) {
		Request request = Request.fromJson(optionsJson);
		JsonObject options = request.options;
		JsonObject relyingParty = object(options, "rp");
		requireText(relyingParty, "name");
		JsonObject user = object(options, "user");
		requireText(user, "name");
		requireText(user, "displayName");
		byte[] userHandle = requireBytes(user, "id");
		if (userHandle.length == 0 || userHandle.length > MAXIMUM_USER_HANDLE_LENGTH)
			throw refusal("TypeError", "user.id must have 1 to 64 bytes");
		String challenge = encode(requireBytes(options, "challenge"));
		List<byte[]> excluded = credentialIds(options, "excludeCredentials", false);
		boolean allowsEs256 = allowsEs256(options);
		UUID reportedAaguid = reportedAaguid(text(options, "attestation").orElse("none"));
		String relyingPartyId = requireRelyingPartyId(text(relyingParty, "id"));
		if (!allowsEs256)
			throw refusal("NotSupportedError", "pubKeyCredParams must allow ES256 (-7), the only algorithm of this device");

		JsonObject selection = object(options, "authenticatorSelection");
		String verification = text(selection, "userVerification").orElse("preferred");
		boolean conditional = request.mediation.equals("conditional");
		if (conditional && this.securityKey)
			throw refusal("NotAllowedError", "a security key cannot create a credential without a prompt");
		if (conditional && verification.equals("required"))
			throw refusal("ConstraintError", "creation without a prompt cannot verify the user");
		String attachment = text(selection, "authenticatorAttachment").orElse("");
		if (attachment.equals(this.securityKey ? "platform" : "cross-platform"))
			throw refusal("NotAllowedError", "the options ask for an authenticator that is " + attachment);

		boolean discoverable = !this.securityKey || asksForDiscoverable(selection);
		JsonObject extensionResults = isTrue(object(options, "extensions"), "credProps") ? JsonObject.builder()
				.put("credProps", JsonObject.builder().put("rk", discoverable).build()).build() : JsonObject.emptyInstance();
		int flags = CREDENTIAL_INCLUDED | (conditional ? 0 : userFlags(verification)) | (this.securityKey ? 0 : SYNCED);
		KeyPair keys = generateKeyPair();
		Passkey passkey = new Passkey(relyingPartyId, userHandle, randomId(), keys.getPrivate(), discoverable);
		int counter;
		this.lock.lock();
		try {
			if (this.passkeys.stream().anyMatch(known -> known.relyingPartyId.equals(relyingPartyId) && known.isIn(excluded)))
				throw refusal("InvalidStateError", "this device already has a passkey that excludeCredentials names");
			if (discoverable)
				this.passkeys.removeIf(known -> known.discoverable && known.relyingPartyId.equals(relyingPartyId)
						&& Arrays.equals(known.userHandle, userHandle));
			if (this.passkeys.size() >= MAXIMUM_PASSKEYS)
				throw new IllegalStateException("This device already holds " + MAXIMUM_PASSKEYS
						+ " passkeys. Use one device per user.");
			this.passkeys.add(passkey);
			counter = nextCounter();
		} finally {
			this.lock.unlock();
		}

		byte[] publicKey = keys.getPublic().getEncoded();
		byte[] authenticatorData = authenticatorData(relyingPartyId, flags, counter,
				attestedCredential(reportedAaguid, passkey, publicKey));
		JsonObject response = JsonObject.builder()
				.put("clientDataJSON", encode(clientData("webauthn.create", challenge)))
				.put("authenticatorData", encode(authenticatorData))
				.put("attestationObject", encode(attestationObject(authenticatorData)))
				.put("publicKey", encode(publicKey))
				.put("publicKeyAlgorithm", ES256)
				.put("transports", JsonArray.fromElements(this.transports.stream().map(JsonString::fromValue).toList()))
				.build();
		return credential(passkey, response, extensionResults);
	}

	/**
	 * Signs a challenge with a passkey, as {@code navigator.credentials.get()} does, and returns the credential's
	 * {@code toJSON()} text. If the options name no credentials, only a passkey that can sign in alone answers. The
	 * answer has no {@code userHandle} for a credential that cannot.
	 *
	 * @param optionsJson the text your server sends, in the same forms as for {@link #create}
	 * @return the JSON text for your server
	 * @throws NullPointerException     if {@code optionsJson} is {@code null}
	 * @throws IllegalArgumentException if {@code optionsJson} is refused as in {@link #create}
	 * @throws IllegalStateException    if a browser or this device would refuse the options, for example with
	 *                                  {@code NotAllowedError} if no passkey on this device fits them
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull String get(@NonNull String optionsJson) {
		Request request = Request.fromJson(optionsJson);
		JsonObject options = request.options;
		String challenge = encode(requireBytes(options, "challenge"));
		boolean namesCredentials = !objects(options, "allowCredentials").isEmpty();
		List<byte[]> allowed = credentialIds(options, "allowCredentials", true);
		String relyingPartyId = requireRelyingPartyId(text(options, "rpId"));
		// Conditional mediation offers passkeys in a form's autofill, where only those that can sign in alone appear.
		boolean discoverableOnly = !namesCredentials || request.mediation.equals("conditional");
		int flags = userFlags(text(options, "userVerification").orElse("preferred")) | (this.securityKey ? 0 : SYNCED);
		Passkey passkey;
		int counter;
		this.lock.lock();
		try {
			passkey = this.passkeys.stream().filter(known -> known.relyingPartyId.equals(relyingPartyId)
							&& (!namesCredentials || known.isIn(allowed)) && (known.discoverable || !discoverableOnly))
					.reduce((older, newer) -> newer)
					.orElseThrow(() -> refusal("NotAllowedError", "no passkey on this device fits the request"));
			counter = nextCounter();
		} finally {
			this.lock.unlock();
		}

		byte[] clientData = clientData("webauthn.get", challenge);
		byte[] authenticatorData = authenticatorData(relyingPartyId, flags, counter, new byte[0]);
		JsonObject.Builder response = JsonObject.builder()
				.put("clientDataJSON", encode(clientData))
				.put("authenticatorData", encode(authenticatorData))
				.put("signature", encode(sign(passkey, authenticatorData, clientData)));
		if (passkey.discoverable)
			response.put("userHandle", encode(passkey.userHandle));
		return credential(passkey, response.build(), JsonObject.emptyInstance());
	}

	/**
	 * Registers a passkey or a security key through your relying party, in your own store, and returns the proof that it
	 * created. The options choose the {@link WebAuthnRegistrationOptions#getMode() mode}.
	 *
	 * @param relyingParty your relying party, which must accept this device's origin
	 * @param options      the account and the mode, as your application sets them
	 * @return the proof created by {@code relyingParty}
	 * @throws NullPointerException  if an argument is {@code null}
	 * @throws IllegalStateException if the device refuses as in {@link #create}, or the relying party did not accept the
	 *                               registration; the message names its result and reason
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull WebAuthnRegistration register(@NonNull WebAuthnRelyingParty relyingParty,
			@NonNull WebAuthnRegistrationOptions options) {
		OperationBinding binding = OperationBinding.fresh();
		WebAuthnRegistrationRequestResult begun = requireNonNull(relyingParty)
				.beginRegistrationResult(requireNonNull(options), binding);
		if (!(begun instanceof WebAuthnRegistrationRequestResult.Prepared prepared))
			throw refused("registration", begun, begun instanceof WebAuthnRegistrationRequestResult.Rejected rejected
					? rejected.getReason() : null);
		WebAuthnBrowserRequest request = prepared.getRequest();
		WebAuthnRegistrationResult result = relyingParty.completeRegistrationResult(request.getCeremonyId(),
				utf8(create(request.getJson())), binding);
		if (result instanceof WebAuthnRegistrationResult.Succeeded success)
			return success.getRegistration();
		throw refused("registration", result, result instanceof WebAuthnRegistrationResult.Rejected rejected
				? rejected.getReason() : null);
	}

	/**
	 * Signs in with the newest passkey of this device, through your relying party, and returns the proof that it
	 * created.
	 *
	 * @param relyingParty your relying party, where this device registered a passkey
	 * @return the proof created by {@code relyingParty}
	 * @throws NullPointerException  if {@code relyingParty} is {@code null}
	 * @throws IllegalStateException if the device refuses as in {@link #get}, or the relying party did not accept the
	 *                               sign-in; the message names its result and reason
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull WebAuthnAuthentication signIn(@NonNull WebAuthnRelyingParty relyingParty) {
		OperationBinding binding = OperationBinding.fresh();
		WebAuthnBrowserRequest request = prepared("sign-in",
				requireNonNull(relyingParty).beginAuthenticationResult(binding));
		WebAuthnAuthenticationResult result = relyingParty.completeAuthenticationResult(request.getCeremonyId(),
				utf8(get(request.getJson())), binding);
		if (result instanceof WebAuthnAuthenticationResult.Succeeded success)
			return success.getAuthentication();
		throw refused("sign-in", result, result instanceof WebAuthnAuthenticationResult.Rejected rejected
				? rejected.getReason() : null);
	}

	/**
	 * Confirms a sensitive action of a signed-in user with the newest passkey of this device, through your relying
	 * party, and returns the proof that it created.
	 *
	 * @param relyingParty your relying party, where this device registered a passkey
	 * @param userHandle   the handle of the signed-in account
	 * @param purpose      the action that your application will check on the proof
	 * @return the proof created by {@code relyingParty}
	 * @throws NullPointerException     if an argument is {@code null}
	 * @throws IllegalArgumentException if the relying party refuses the form of {@code userHandle} or {@code purpose}
	 * @throws IllegalStateException    if the device refuses as in {@link #get}, or the relying party did not accept the
	 *                                  answer; the message names its result and reason
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull WebAuthnReauthentication reauthenticate(@NonNull WebAuthnRelyingParty relyingParty,
			byte @NonNull [] userHandle, @NonNull String purpose) {
		OperationBinding binding = OperationBinding.fresh();
		WebAuthnBrowserRequest request = prepared("reauthentication", requireNonNull(relyingParty)
				.beginReauthenticationResult(requireNonNull(userHandle), requireNonNull(purpose), binding));
		WebAuthnReauthenticationResult result = relyingParty.completeReauthenticationResult(userHandle, purpose,
				request.getCeremonyId(), utf8(get(request.getJson())), binding);
		if (result instanceof WebAuthnReauthenticationResult.Succeeded success)
			return success.getReauthentication();
		throw refused("reauthentication", result, result instanceof WebAuthnReauthenticationResult.Rejected rejected
				? rejected.getReason() : null);
	}

	/**
	 * Proves the second factor after a password with this device, through your relying party, and returns the proof that
	 * it created.
	 *
	 * @param relyingParty your relying party, where this device registered a credential
	 * @param userHandle   the handle of the account whose password your application checked
	 * @return the proof created by {@code relyingParty}
	 * @throws NullPointerException     if an argument is {@code null}
	 * @throws IllegalArgumentException if the relying party refuses the form of {@code userHandle}
	 * @throws IllegalStateException    if the device refuses as in {@link #get}, or the relying party did not accept the
	 *                                  answer; the message names its result and reason
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public @NonNull WebAuthnSecondFactor secondFactor(@NonNull WebAuthnRelyingParty relyingParty,
			byte @NonNull [] userHandle) {
		OperationBinding binding = OperationBinding.fresh();
		WebAuthnBrowserRequest request = prepared("second factor", requireNonNull(relyingParty)
				.beginSecondFactorResult(requireNonNull(userHandle), binding));
		WebAuthnSecondFactorResult result = relyingParty.completeSecondFactorResult(userHandle, request.getCeremonyId(),
				utf8(get(request.getJson())), binding);
		if (result instanceof WebAuthnSecondFactorResult.Succeeded success)
			return success.getSecondFactor();
		throw refused("second factor", result, result instanceof WebAuthnSecondFactorResult.Rejected rejected
				? rejected.getReason() : null);
	}

	/**
	 * Sets the signature counter of a security key back to zero. Its next answer then looks like that of a copied key,
	 * and Revetsec refuses it with {@link WebAuthnRejectionReason#COUNTER_RISK}.
	 *
	 * @throws IllegalStateException if this device syncs its passkeys, because its counter is always zero
	 * @since 1.2.0
	 */
	public void rewindSignatureCounter() {
		if (!this.securityKey)
			throw new IllegalStateException("Only a security key counts its signatures.");
		this.lock.lock();
		try {
			this.signatureCounter = 0;
		} finally {
			this.lock.unlock();
		}
	}

	/**
	 * Describes this device without its passkeys.
	 *
	 * @return the redacted description
	 * @since 1.2.0
	 */
	@Override
	public @NonNull String toString() {
		return "VirtualPasskeyDevice{origin=" + this.origin + ", passkeys=<redacted>}";
	}

	// The browser's checks.

	/**
	 * The relying party ID must be the page's host or a parent domain of it. One label is never a registrable domain.
	 */
	private @NonNull String requireRelyingPartyId(@NonNull Optional<@NonNull String> requested) {
		String id = requested.orElse(this.host);
		if (id.equals(this.host) || (id.contains(".") && this.host.endsWith("." + id)))
			return id;
		throw refusal("SecurityError", "the relying party ID is neither the host of " + this.origin
				+ " nor a parent domain of it");
	}

	/**
	 * Reads every entry, as a browser does, so that a malformed one after ES256 is refused too.
	 */
	private static boolean allowsEs256(@NonNull JsonObject options) {
		requireMember(options, "pubKeyCredParams", JsonArray.class);
		boolean allowed = false;
		for (JsonObject parameter : objects(options, "pubKeyCredParams")) {
			String type = requireText(parameter, "type");
			JsonNumber algorithm = requireMember(parameter, "alg", JsonNumber.class);
			allowed |= type.equals("public-key") && algorithm.equals(JsonNumber.fromValue(ES256));
		}
		return allowed;
	}

	/**
	 * Chrome removes the AAGUID of a security key, but not that of a password manager, unless the options ask for
	 * attestation.
	 */
	private @NonNull UUID reportedAaguid(@NonNull String attestation) {
		return !this.securityKey || List.of("indirect", "direct", "enterprise").contains(attestation)
				? this.aaguid : Builder.NO_AAGUID;
	}

	private static boolean asksForDiscoverable(@NonNull JsonObject selection) {
		return switch (text(selection, "residentKey").orElse("")) {
			case "required", "preferred" -> true;
			case "discouraged" -> false;
			default -> isTrue(selection, "requireResidentKey");
		};
	}

	private static int userFlags(@NonNull String verification) {
		return verification.equals("discouraged") ? USER_PRESENT : USER_PRESENT | USER_VERIFIED;
	}

	private @NonNull List<byte @NonNull []> credentialIds(@NonNull JsonObject options, @NonNull String name,
			boolean onlyMyTransports) {
		List<byte[]> ids = new ArrayList<>();
		for (JsonObject credential : objects(options, name)) {
			String type = requireText(credential, "type");
			byte[] id = requireBytes(credential, "id");
			boolean myTransport = namesMyTransport(credential); // Read even if it does not matter, as a browser does.
			if (type.equals("public-key") && (myTransport || !onlyMyTransports))
				ids.add(id);
		}
		return ids;
	}

	private boolean namesMyTransport(@NonNull JsonObject credential) {
		List<JsonValue> named = member(credential, "transports", JsonArray.class).map(JsonArray::getElements)
				.orElse(List.of());
		return named.isEmpty() || this.transports.stream().map(JsonString::fromValue).anyMatch(named::contains);
	}

	/**
	 * Requires the lock.
	 */
	private int nextCounter() {
		return this.securityKey ? ++this.signatureCounter : 0;
	}

	// The messages.

	private @NonNull String credential(@NonNull Passkey passkey, @NonNull JsonObject response,
			@NonNull JsonObject extensionResults) {
		String id = encode(passkey.credentialId);
		return JsonObject.builder().put("id", id).put("rawId", id).put("type", "public-key")
				.put("authenticatorAttachment", this.securityKey ? "cross-platform" : "platform")
				.put("response", response)
				.put("clientExtensionResults", extensionResults)
				.build().toJson();
	}

	private byte @NonNull [] clientData(@NonNull String type, @NonNull String challenge) {
		return utf8(JsonObject.builder().put("type", type).put("challenge", challenge).put("origin", this.origin)
				.put("crossOrigin", false).build().toJson());
	}

	private static byte @NonNull [] authenticatorData(@NonNull String relyingPartyId, int flags, int counter,
			byte @NonNull [] attestedCredential) {
		return ByteBuffer.allocate(37 + attestedCredential.length).put(sha256(utf8(relyingPartyId))).put((byte) flags)
				.putInt(counter).put(attestedCredential).array();
	}

	/**
	 * The AAGUID, the credential ID and the public key as a COSE_Key map: kty EC2, alg ES256, crv P-256, x and y.
	 */
	private static byte @NonNull [] attestedCredential(@NonNull UUID aaguid, @NonNull Passkey passkey,
			byte @NonNull [] subjectPublicKeyInfo) {
		HexFormat hex = HexFormat.of();
		// An encoded P-256 key ends with both coordinates at their full length.
		int y = subjectPublicKeyInfo.length - P256_COORDINATE_LENGTH;
		return ByteBuffer.allocate(16 + 2 + passkey.credentialId.length + 77)
				.putLong(aaguid.getMostSignificantBits()).putLong(aaguid.getLeastSignificantBits())
				.putShort((short) passkey.credentialId.length).put(passkey.credentialId)
				.put(hex.parseHex("a5010203262001215820"))
				.put(subjectPublicKeyInfo, y - P256_COORDINATE_LENGTH, P256_COORDINATE_LENGTH)
				.put(hex.parseHex("225820")).put(subjectPublicKeyInfo, y, P256_COORDINATE_LENGTH).array();
	}

	/**
	 * The CBOR map {"fmt": "none", "attStmt": {}, "authData": data}, which browsers send when no attestation is asked for.
	 */
	private static byte @NonNull [] attestationObject(byte @NonNull [] authenticatorData) {
		byte[] head = HexFormat.of().parseHex("a363666d74646e6f6e656761747453746d74a068617574684461746158");
		return ByteBuffer.allocate(head.length + 1 + authenticatorData.length).put(head)
				.put((byte) authenticatorData.length).put(authenticatorData).array();
	}

	private static byte @NonNull [] sign(@NonNull Passkey passkey, byte @NonNull [] authenticatorData,
			byte @NonNull [] clientData) {
		try {
			Signature signature = Signature.getInstance("SHA256withECDSA");
			signature.initSign(passkey.privateKey);
			signature.update(authenticatorData);
			signature.update(sha256(clientData));
			return signature.sign();
		} catch (GeneralSecurityException unavailable) {
			throw new IllegalStateException("This Java runtime cannot sign with ES256.", unavailable);
		}
	}

	private static @NonNull KeyPair generateKeyPair() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
			generator.initialize(new ECGenParameterSpec("secp256r1"));
			return generator.generateKeyPair();
		} catch (GeneralSecurityException unavailable) {
			throw new IllegalStateException("This Java runtime cannot generate an ES256 key.", unavailable);
		}
	}

	private byte @NonNull [] randomId() {
		byte[] id = new byte[32];
		this.random.nextBytes(id);
		return id;
	}

	private static byte @NonNull [] sha256(byte @NonNull [] input) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(input);
		} catch (GeneralSecurityException unavailable) {
			throw new IllegalStateException("This Java runtime has no SHA-256.", unavailable);
		}
	}

	private static byte @NonNull [] utf8(@NonNull String text) {
		return text.getBytes(StandardCharsets.UTF_8);
	}

	private static @NonNull String encode(byte @NonNull [] bytes) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	// Reading the options.

	/**
	 * An optional member. A value of another type is refused, although a browser would convert some of them.
	 */
	private static <T extends JsonValue> @NonNull Optional<@NonNull T> member(@NonNull JsonObject object,
			@NonNull String name, @NonNull Class<@NonNull T> type) {
		Optional<JsonValue> value = object.find(name);
		if (!value.stream().allMatch(type::isInstance))
			throw refusal("TypeError", "the member " + name + " has the wrong type");
		return value.map(type::cast);
	}

	private static <T extends JsonValue> @NonNull T requireMember(@NonNull JsonObject object, @NonNull String name,
			@NonNull Class<@NonNull T> type) {
		return member(object, name, type)
				.orElseThrow(() -> refusal("TypeError", "the member " + name + " is missing"));
	}

	private static @NonNull JsonObject object(@NonNull JsonObject object, @NonNull String name) {
		return member(object, name, JsonObject.class).orElse(JsonObject.emptyInstance());
	}

	private static @NonNull List<@NonNull JsonObject> objects(@NonNull JsonObject object, @NonNull String name) {
		return member(object, name, JsonArray.class).map(JsonArray::getElements).orElse(List.of()).stream()
				.map(element -> {
					if (element instanceof JsonObject value)
						return value;
					throw refusal("TypeError", name + " must be a list of objects");
				}).toList();
	}

	private static @NonNull Optional<@NonNull String> text(@NonNull JsonObject object, @NonNull String name) {
		return member(object, name, JsonString.class).map(JsonString::getValue);
	}

	private static boolean isTrue(@NonNull JsonObject object, @NonNull String name) {
		return member(object, name, JsonBoolean.class).filter(JsonBoolean.trueInstance()::equals).isPresent();
	}

	private static @NonNull String requireText(@NonNull JsonObject object, @NonNull String name) {
		return requireMember(object, name, JsonString.class).getValue();
	}

	private static byte @NonNull [] requireBytes(@NonNull JsonObject object, @NonNull String name) {
		String text = requireText(object, name);
		try {
			if (!text.endsWith("="))
				return Base64.getUrlDecoder().decode(text);
		} catch (IllegalArgumentException malformed) {
			// The JDK's message repeats a part of the input.
		}
		throw refusal("EncodingError", "the member " + name + " is not base64url without padding");
	}

	private static @NonNull IllegalStateException refusal(@NonNull String error, @NonNull String message) {
		return new IllegalStateException(error + ": " + message + ".");
	}

	// The application's relying party.

	private static @NonNull WebAuthnBrowserRequest prepared(@NonNull String operation,
			@NonNull WebAuthnAuthenticationRequestResult result) {
		if (result instanceof WebAuthnAuthenticationRequestResult.Prepared prepared)
			return prepared.getRequest();
		throw refused(operation, result, result instanceof WebAuthnAuthenticationRequestResult.Rejected rejected
				? rejected.getReason() : null);
	}

	private static @NonNull IllegalStateException refused(@NonNull String operation, @NonNull Object result,
			@Nullable WebAuthnRejectionReason reason) {
		return new IllegalStateException("The relying party did not accept the " + operation + ": "
				+ result.getClass().getSimpleName() + (reason == null ? "" : " (" + reason + ")") + ".");
	}

	/**
	 * The options and the mediation that the page script passes to the browser.
	 */
	@Immutable
	private static final class Request {
		private final @NonNull JsonObject options;
		private final @NonNull String mediation;

		private Request(@NonNull JsonObject options, @NonNull String mediation) {
			// A browser refuses these two in the wrong type, whether or not it acts on them.
			member(options, "hints", JsonArray.class);
			member(options, "extensions", JsonObject.class);
			this.options = options;
			this.mediation = mediation;
		}

		static @NonNull Request fromJson(@NonNull String json) {
			JsonObject given = JsonReader.readObject(requireNonNull(json));
			if (given.find("publicKey").isEmpty())
				return new Request(given, "optional");
			String mediation = text(given, "mediation").orElse("optional");
			if (mediation.equals("silent"))
				throw refusal("NotAllowedError", "a passkey cannot be used with silent mediation");
			if (!List.of("optional", "required", "conditional").contains(mediation))
				throw refusal("TypeError", "mediation has an unknown value");
			return new Request(object(given, "publicKey"), mediation);
		}
	}

	@Immutable
	private static final class Passkey {
		private final @NonNull String relyingPartyId;
		private final byte @NonNull [] userHandle;
		private final byte @NonNull [] credentialId;
		private final @NonNull PrivateKey privateKey;
		private final boolean discoverable;

		private Passkey(@NonNull String relyingPartyId, byte @NonNull [] userHandle, byte @NonNull [] credentialId,
				@NonNull PrivateKey privateKey, boolean discoverable) {
			this.relyingPartyId = relyingPartyId;
			this.userHandle = userHandle;
			this.credentialId = credentialId;
			this.privateKey = privateKey;
			this.discoverable = discoverable;
		}

		private boolean isIn(@NonNull List<byte @NonNull []> ids) {
			return ids.stream().anyMatch(id -> Arrays.equals(id, this.credentialId));
		}
	}

	/**
	 * Configures a {@link VirtualPasskeyDevice}.
	 *
	 * @author <a href="https://www.revetkn.com">Mark Allen</a>
	 * @since 1.2.0
	 */
	@NotThreadSafe
	@CheckReturnValue
	public static final class Builder {
		private static final @NonNull Pattern ORIGIN = Pattern.compile("(https?)://([a-z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?");
		private static final @NonNull Pattern LABEL = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");
		private static final @NonNull UUID NO_AAGUID = new UUID(0, 0);

		private final @NonNull String origin;
		private final @NonNull String host;
		private boolean securityKey;
		private @NonNull UUID aaguid = NO_AAGUID;

		private Builder(@NonNull String origin) {
			Matcher matcher = ORIGIN.matcher(requireNonNull(origin));
			if (!matcher.matches() || !isSecureContext(matcher.group(1), matcher.group(2), matcher.group(3)))
				throw new IllegalArgumentException("The origin must be https:// with a lowercase domain name, or "
						+ "http://localhost, without a default port or a path.");
			this.origin = origin;
			this.host = matcher.group(2);
		}

		private static boolean isSecureContext(@NonNull String scheme, @NonNull String host, @Nullable String port) {
			boolean https = scheme.equals("https");
			if (port != null && (Integer.parseInt(port) > 65_535 || port.equals(https ? "443" : "80")))
				return false;
			if (host.equals("localhost"))
				return true;
			List<String> labels = List.of(host.split("\\.", -1));
			// A host whose last label is a number is an IP address.
			return https && labels.size() > 1 && labels.stream().allMatch(label -> LABEL.matcher(label).matches())
					&& !labels.get(labels.size() - 1).chars().allMatch(Character::isDigit);
		}

		/**
		 * Chooses the kind of device: a security key that the user connects, or a password manager that syncs passkeys.
		 *
		 * @param value {@code true} for a security key, or {@code false} or {@code null} for synced passkeys
		 * @return this builder
		 * @since 1.2.0
		 */
		@CanIgnoreReturnValue
		public @NonNull Builder securityKey(@Nullable Boolean value) {
			this.securityKey = Boolean.TRUE.equals(value);
			return this;
		}

		/**
		 * Sets the identifier that names the password manager or model, for an application that shows it to the user. For a
		 * security key, the answer contains it only if the options ask for attestation, as in Chrome. The options of
		 * {@link WebAuthnRelyingParty} never do, so your application sees no AAGUID for a security key.
		 *
		 * @param value the AAGUID, or {@code null} for a device that reports none
		 * @return this builder
		 * @since 1.2.0
		 */
		@CanIgnoreReturnValue
		public @NonNull Builder aaguid(@Nullable UUID value) {
			this.aaguid = value == null ? NO_AAGUID : value;
			return this;
		}

		/**
		 * Returns a device without passkeys.
		 *
		 * @return the thread-safe device
		 * @since 1.2.0
		 */
		@CheckReturnValue
		public @NonNull VirtualPasskeyDevice build() {
			return new VirtualPasskeyDevice(this);
		}
	}
}
