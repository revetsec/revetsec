# Workload identity

Get an access token with the identity that Kubernetes, GitHub Actions or another platform gave this
process, and call a second API for the user who called yours. The application has no client secret and
no private key. The [OAuth client guide](../../docs/oauth-client.md#use-a-platform-issued-identity)
explains each step.

- [WorkloadIdentityExample](src/main/java/example/workload/WorkloadIdentityExample.java) requests a token
  with the client credentials grant. Run it to check a deployment.
- [GitHubActionsIdentity](src/main/java/example/workload/GitHubActionsIdentity.java) asks the GitHub
  Actions runner for the job's identity token.
- [DownstreamTokens](src/main/java/example/workload/DownstreamTokens.java) validates a caller's access
  token and presents the same token to Microsoft Entra ID with the on-behalf-of flow.

## Build and run

Install the matching core with the [parent instructions](../README.md#build-with-maven), then build the
example from the core repository root:

```sh
mvn -B -ntp -f examples/pom.xml -pl workload-identity -am verify
```

Run it where the platform provides the identity:

```sh
java -jar examples/workload-identity/target/revetsec-workload-identity-1.0.0.jar \
  ISSUER CLIENT_ID ASSERTION_AUDIENCE SCOPE [SCOPE ...]
```

`ASSERTION_AUDIENCE` is the exact audience that the authorization server expects in the platform's
token. A token with any other audience is never sent. The program prints that it received a token, or
the reason it did not. It never prints a token.

### Microsoft Entra ID from Kubernetes

With Microsoft Entra Workload ID, the pod receives `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_CLIENT_ID` and
`AZURE_TENANT_ID`. Register the pod's service account as a federated credential of the application.

```sh
java -jar revetsec-workload-identity-1.0.0.jar \
  "https://login.microsoftonline.com/$AZURE_TENANT_ID/v2.0" "$AZURE_CLIENT_ID" \
  api://AzureADTokenExchange https://graph.microsoft.com/.default
```

For another cluster or authorization server, project a service account token with its own audience and
a short lifetime, and name the file in `CLIENT_ASSERTION_FILE`. Keep the `lib` directory beside the JAR.

### GitHub Actions

Give the job the `id-token: write` permission and register the repository as a federated credential. The
runner then sets `ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, which the program
uses when neither file variable is set.

## Calling a second API

`DownstreamTokens` is a recipe for your API's request handler. Create one instance and share it across
requests. Build its `JwtAccessTokenValidator` with the
[settings for Microsoft Entra ID](../../docs/compatibility-modes.md#accesstokencompatibilitymodeuntyped_access_tokens),
because the default settings refuse Entra's access tokens. Add your own check of what the caller may do
where its comment says so.

| Outcome | What the API does |
| --- | --- |
| `Issued` | Calls the second API with the token, for this request only |
| `Unauthorized` | Answers 401; the caller's token was not sent anywhere |
| `SignInAgain` | Answers 401 with the prepared `WWW-Authenticate` value, so that the client signs the user in again |
| `Refused` | Answers with an error of its own |

The tests run against a loopback server and contact no provider.
