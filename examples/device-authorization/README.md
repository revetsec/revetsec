# Device authorization CLI

This Java 17 source-file example requests OAuth access for a terminal application. Register a public device client with the provider. Supply the issuer URL, its registered client ID, and any requested scope names. The CLI discovers the provider’s endpoints, displays the user code and verification address, and waits until approval, denial, or expiry. Press Ctrl+C to cancel.

From the core checkout with the 1.1.0 development JAR built locally, run

```sh
java -cp target/revetsec-1.1.0-SNAPSHOT.jar \
  examples/device-authorization/DeviceAuthorizationExample.java \
  https://login.example.com/tenant registered-terminal-client read
```

Replace the example issuer, client ID and scope with the provider’s configuration. On successful authorization the example prints a completion message and discards the issued tokens. In an application, use the access token only for its intended resource. See the [OAuth client guide](../../docs/oauth-client.md#device-authorization-for-terminal-applications) for polling outcomes and cancellation.

For device sign-in that establishes the user’s identity, use an OIDC registration and validate the provider’s ID token through the [OIDC device sign-in API](../../docs/oauth-client.md#sign-in-with-a-verified-openid-connect-identity).

## Google device registration

Create a Google OAuth client of type **TVs and Limited Input devices** and enable the API that corresponds to the requested scope. Supply the registered secret through the process environment variable `GOOGLE_DEVICE_CLIENT_SECRET`. The following example requests Google's supported Drive file scope. Choose a scope appropriate to your application from the [Google device-flow scope list](https://developers.google.com/identity/protocols/oauth2/limited-input-device#allowedscopes).

```sh
java -cp target/revetsec-1.1.0-SNAPSHOT.jar \
  examples/device-authorization/DeviceAuthorizationExample.java \
  --google registered-google-device-client-id https://www.googleapis.com/auth/drive.file
```

The Google path discovers endpoints from `https://accounts.google.com`. It sends the client secret only when polling the token endpoint. The example discards issued credentials. Google compatibility is covered by local HTTPS fixtures using the provider's documented responses. Running this command with your registration performs a live authorization.
