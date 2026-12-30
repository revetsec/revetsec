# Shared MCP resource smoke check

Run on Node 24 and JDK 21 after [building the examples](../../examples/README.md#build-with-maven). The launcher starts an isolated issuer on numeric loopback with disposable keys and accounts. The pinned test dependencies stay in this directory.

```sh
npm ci --prefix interop/mcp --ignore-scripts --no-fund --no-audit
node interop/mcp/exercise.mjs "$PWD/examples/self-issued/target/self-issued-1.0.0.jar"
```

A separate Node client creates its own P-256 key and ES256 proofs with `node:crypto`. It checks the returned token's signature against issuer keys and the `cnf.jkt` thumbprint against its own key. It then calls the protected MCP resource with a proof for the access token and checks that a different target is refused.

The TypeScript SDK discovers the audience and authorization server, requests both scopes through the advertised metadata, and calls `whoami` with each machine authentication method. The registrations have separate permissions and partitions. The Inspector CLI uses an ephemeral read-only configuration with a credential from the example's own PKCE login and consent. The local launcher deletes its disposable configuration and stops its child on exit. Do not retain credentials or log the form bodies.

## Exercise both callers over HTTPS

After the example reactor has passed, run `node interop/mcp/https.mjs` at the repository root with Node 24, Maven, Java 21 and its `keytool` on the path. This separate check needs IPv4 and IPv6 loopback. It runs the shared endpoint socket test with two temporary TLS listeners on `::1`, forwarding to the application on `127.0.0.1` at the same ports. Only the test JVM uses the generated trust store and the temporary mapping for `localhost`. It checks discovery, machine and user proofs, and a race between two restarted clients sharing one local store. Only one refresh reaches the issuer. Both clients observe the same generation and proof key. After access token revocation, introspection reports the token inactive, the online resource denies access and offline JWT validation still accepts the unexpired token. The machine keeps its own access. The server and test client use Revetsec. The Inspector and TypeScript checks above are independent bearer clients.
