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
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.DeviceAuthorization;
import com.revetsec.oauth.DeviceAuthorizationResult;
import com.revetsec.oauth.DeviceTokenPollResult;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.OAuthException;
import com.revetsec.oauth.TokenRequestOptions;
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/** Java 17 public CLI client for an OAuth server supporting RFC 8628. */
public final class DeviceAuthorizationExample {
    private DeviceAuthorizationExample() { }

    public static void main(String[] args) {
        if (args.length < 2) {
            System.err.println("Usage: DeviceAuthorizationExample.java ISSUER CLIENT_ID [SCOPE ...]");
            System.err.println("   or: DeviceAuthorizationExample.java --google CLIENT_ID SCOPE [SCOPE ...]");
            System.exit(2);
        }
        int status;
        try {
            boolean google = "--google".equals(args[0]);
            var builder = OAuthClient.withIssuer(google ? "https://accounts.google.com" : args[0]).clientId(args[1]);
            if (google) {
                String secret = System.getenv("GOOGLE_DEVICE_CLIENT_SECRET");
                if (secret == null || secret.isEmpty() || args.length < 3) {
                    System.err.println("Google device authorization requires GOOGLE_DEVICE_CLIENT_SECRET and at least one supported scope.");
                    System.exit(2);
                    return;
                }
                builder = builder.googleDeviceAuthorizationCompatibility(true)
                        .clientAuthentication(ClientAuthentication.fromClientSecretPost(secret));
            } else {
                builder = builder.clientAuthentication(ClientAuthentication.noneInstance());
            }
            var client = builder.build();
            var scopes = Set.copyOf(Arrays.asList(args).subList(2, args.length));
            var result = client.beginDeviceAuthorizationResult(TokenRequestOptions.builder().scopes(scopes).build());
            if (result instanceof DeviceAuthorizationResult.Started started) {
                status = authorize(started.getAuthorization());
            } else if (result instanceof DeviceAuthorizationResult.Expired) {
                System.err.println("Device instructions expired before they could be displayed. Run the command again.");
                status = 1;
            } else if (result instanceof DeviceAuthorizationResult.Rejected rejected) {
                System.err.println("Device request rejected (" + rejected.getError() + ").");
                status = 1;
            } else {
                status = 1;
            }
        } catch (OAuthException failure) {
            System.err.println("Authorization failed (" + failure.getReason() + ").");
            status = 1;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            status = 130;
        }
        if (status != 0) System.exit(status);
    }

    private static int authorize(DeviceAuthorization grant) throws InterruptedException {
        Thread shutdown = new Thread(grant::cancel, "cancel-device-authorization");
        Runtime.getRuntime().addShutdownHook(shutdown);
        try {
            System.out.println("Open " + grant.getVerificationUri().toASCIIString());
            System.out.println("Enter " + grant.getUserCode() + " and confirm the requested access. Press Ctrl+C to cancel.");
            while (true) {
                DeviceTokenPollResult result = grant.pollResult();
                if (result instanceof DeviceTokenPollResult.Retryable retry) {
                    TimeUnit.NANOSECONDS.sleep(retry.getRetryAfter().toNanos());
                } else if (result instanceof DeviceTokenPollResult.Succeeded) {
                    // Real applications use the returned tokens for their configured resource.
                    System.out.println("Authorization completed.");
                    return 0;
                } else if (result instanceof DeviceTokenPollResult.Closed closed) {
                    System.err.println("Authorization ended (" + closed.getReason() + ").");
                    return 1;
                } else if (result instanceof DeviceTokenPollResult.Rejected rejected) {
                    System.err.println("Authorization rejected (" + rejected.getError() + ").");
                    return 1;
                } else {
                    return 1;
                }
            }
        } finally {
            grant.cancel();
            try {
                Runtime.getRuntime().removeShutdownHook(shutdown);
            } catch (IllegalStateException shuttingDown) {
                // The JVM is already running its cancellation hook.
            }
        }
    }
}
