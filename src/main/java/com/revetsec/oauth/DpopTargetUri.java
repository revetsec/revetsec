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

import com.revetsec.internal.json.AsciiCase;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import javax.annotation.concurrent.Immutable;
import java.net.URI;

/**
 * The public address of an API, and the one comparison of a DPoP proof's htu claim with it (RFC 9449 section 4.3).
 * <p>
 * The expected URI is the configured base URI, without a trailing slash, followed by the raw request path as text. It
 * is never resolved as a reference, because a raw path of {@code //other.example/x} would then replace the host. Only
 * what RFC 3986 section 6.2 calls equivalent is ignored: the case of the scheme, host and percent-encoding digits, a
 * default port, an empty path, and the encoding of unreserved characters. A query or fragment in htu is ignored. A
 * trailing slash, the case of the path and repeated slashes are significant.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@Immutable
final class DpopTargetUri {
	private final @NonNull String origin;
	private final @NonNull String basePath;

	private DpopTargetUri(@NonNull String origin, @NonNull String basePath) {
		this.origin = origin; this.basePath = basePath;
	}

	/** Checks the configured base URI. */
	static @NonNull DpopTargetUri fromPublicBaseUri(@NonNull URI uri, boolean allowInsecureLoopback) {
		ProtectedResourceMetadata.requireResourceUri(uri, allowInsecureLoopback);
		if (uri.getRawQuery() != null) throw new IllegalArgumentException("The public base URI must not have a query.");
		String origin = normalizedOrigin(uri.getScheme() + "://" + uri.getHost() + (uri.getPort() < 0 ? "" : ":" + uri.getPort()));
		String path = uri.getRawPath();
		if (path.endsWith("/")) path = path.substring(0, path.length() - 1);
		if (origin == null || normalizedPath(path) == null)
			throw new IllegalArgumentException("The public base URI must be ASCII without dot segments or bad percent escapes.");
		return new DpopTargetUri(origin, path);
	}

	/**
	 * Whether a proof's htu names this API at a raw request path.
	 * @param rawPath the request path as received, undecoded and without a query
	 * @param htu the claim, untrusted
	 */
	boolean matches(@NonNull String rawPath, @NonNull String htu) {
		if (!rawPath.startsWith("/")) return false;
		String expected = normalizedPath(this.basePath + rawPath);
		int pathStart = pathStart(htu);
		if (expected == null || pathStart < 0 || !this.origin.equals(normalizedOrigin(htu.substring(0, pathStart)))) return false;
		int pathEnd = pathStart;
		while (pathEnd < htu.length() && htu.charAt(pathEnd) != '?' && htu.charAt(pathEnd) != '#') pathEnd++;
		return expected.equals(normalizedPath(htu.substring(pathStart, pathEnd)));
	}

	/** The index after the authority, or -1 if the text has no {@code scheme://}. */
	private static int pathStart(@NonNull String uri) {
		int scheme = uri.indexOf("://");
		if (scheme < 0) return -1;
		int index = scheme + 3;
		while (index < uri.length() && "/?#".indexOf(uri.charAt(index)) < 0) index++;
		return index;
	}

	/** {@code scheme://host[:port]} in lowercase without a default port, or null if it can never match. */
	private static @Nullable String normalizedOrigin(@NonNull String origin) {
		for (int index = 0; index < origin.length(); index++) {
			char c = origin.charAt(index);
			// User info is refused rather than dropped, so it can never hide the real host from a reader.
			if (c <= ' ' || c >= 0x7F || c == '@') return null;
		}
		String folded = AsciiCase.fold(origin);
		String defaultPort = folded.startsWith("https://") ? ":443" : folded.startsWith("http://") ? ":80" : null;
		if (defaultPort == null) return null;
		return folded.endsWith(defaultPort) ? folded.substring(0, folded.length() - defaultPort.length()) : folded;
	}

	/** The path with equivalent percent-encodings made equal, or null if it can never match. */
	private static @Nullable String normalizedPath(@NonNull String path) {
		StringBuilder result = new StringBuilder(path.length() + 1);
		if (path.isEmpty()) result.append('/');
		for (int index = 0; index < path.length(); index++) {
			char c = path.charAt(index);
			if (c <= ' ' || c >= 0x7F || c == '?' || c == '#') return null;
			if (c != '%') { result.append(c); continue; }
			int high = index + 2 < path.length() ? hexDigit(path.charAt(index + 1)) : -1;
			int low = high < 0 ? -1 : hexDigit(path.charAt(index + 2));
			if (low < 0) return null;
			char decoded = (char) (high * 16 + low);
			if (isUnreserved(decoded)) result.append(decoded);
			else result.append('%').append("0123456789ABCDEF".charAt(high)).append("0123456789ABCDEF".charAt(low));
			index += 2;
		}
		String normalized = result.toString();
		for (String segment : normalized.split("/", -1)) if (segment.equals(".") || segment.equals("..")) return null;
		return normalized;
	}

	private static int hexDigit(char c) {
		if (c >= '0' && c <= '9') return c - '0';
		if (c >= 'A' && c <= 'F') return c - 'A' + 10;
		return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
	}

	private static boolean isUnreserved(char c) {
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || "-._~".indexOf(c) >= 0;
	}

	@Override
	public @NonNull String toString() { return "DpopTargetUri{configuration=<redacted>}"; }
}
