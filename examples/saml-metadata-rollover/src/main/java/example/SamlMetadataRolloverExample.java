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

package example;

import com.revetsec.saml.InMemorySamlReplayCache;
import com.revetsec.saml.SamlAuthenticationRequestResult;
import com.revetsec.saml.SamlIdentityProviderMetadata;
import com.revetsec.saml.SamlIdentityProviderMetadataResult;
import com.revetsec.saml.SamlIdentityProviderRollover;
import com.revetsec.saml.SamlServiceProvider;
import org.jspecify.annotations.NonNull;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;

/** Local operator console for approved SAML metadata. */
public final class SamlMetadataRolloverExample {
    private SamlMetadataRolloverExample() {}

    /**
     * Reads an acquisition timestamp and an absolute path per line from the trusted operator.
     * @param args application connection ID and expected IdP entity ID
     * @throws IOException if standard input fails
     */
    public static void main(@NonNull String @NonNull [] args) throws IOException {
        if (args.length != 2) throw new IllegalArgumentException("Pass connection ID and expected entity ID");
        var clock = Clock.systemUTC();
        var rollover = SamlIdentityProviderRollover.fromConnection(args[0], args[1], Duration.ofHours(12), clock);
        var sp = SamlServiceProvider.withEntityId("https://sp.example/saml/metadata")
                .assertionConsumerServiceUrl(URI.create("https://sp.example/saml/acs"))
                .clock(clock).replayCache(InMemorySamlReplayCache.fromLimit(clock, 32)).build();
        var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line;
        while ((line = input.readLine()) != null) {
            if (line.equals("status")) {
                System.out.println(rollover.getCurrent().isPresent() ? "ACTIVE" : "UNAVAILABLE");
                continue;
            }
            if (line.equals("refresh")) {
                System.out.println(rollover.getRefreshAt().map(Instant::toString).orElse("UNAVAILABLE"));
                continue;
            }
            if (line.equals("login")) {
                var connection = rollover.getCurrent();
                if (connection.isEmpty()) {
                    System.out.println("UNAVAILABLE");
                    continue;
                }
                var request = sp.beginAuthenticationResult(connection.orElseThrow());
                if (request instanceof SamlAuthenticationRequestResult.Prepared prepared) {
                    URI redirect = prepared.getRedirectUri();
                    System.out.println("PREPARED " + redirect.getScheme() + "://" + redirect.getRawAuthority() + redirect.getRawPath());
                } else if (request instanceof SamlAuthenticationRequestResult.Unavailable) {
                    System.out.println("UNAVAILABLE");
                } else {
                    System.out.println("LOGIN CONFIGURATION REJECTED");
                }
                continue;
            }
            int split = line.indexOf(' ');
            if (split < 1) { System.out.println("INVALID INPUT"); continue; }
            try {
                Instant acquiredAt = Instant.parse(line.substring(0, split));
                Path file = Path.of(line.substring(split + 1));
                if (!file.isAbsolute() || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    System.out.println("FILE UNAVAILABLE");
                    continue;
                }
                byte[] xml;
                try (var stream = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
                    xml = stream.readNBytes(262_145);
                }
                if (xml.length > 262_144) { System.out.println("METADATA REJECTED LIMIT_EXCEEDED"); continue; }
                var parsed = SamlIdentityProviderMetadata.fromXmlResult(xml, args[1], clock);
                if (parsed instanceof SamlIdentityProviderMetadataResult.Parsed approved) {
                    var metadata = approved.getMetadata();
                    // An application that needs logout can keep the current snapshot when one of these is a logout endpoint.
                    if (!metadata.getDroppedEndpoints().isEmpty())
                        System.out.println("ENDPOINTS NOT USED " + metadata.getDroppedEndpoints());
                    System.out.println(rollover.replaceApprovedMetadata(metadata, acquiredAt));
                } else if (parsed instanceof SamlIdentityProviderMetadataResult.Rejected rejected) {
                    System.out.println("METADATA REJECTED " + rejected.getReason());
                } else {
                    System.out.println("METADATA UNAVAILABLE");
                }
            } catch (DateTimeParseException | IllegalArgumentException invalid) {
                System.out.println("INVALID INPUT");
            } catch (IOException unavailable) {
                System.out.println("FILE UNAVAILABLE");
            }
        }
    }
}
