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
package example.issuer;

import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.JwksSource;
import com.revetsec.jose.StaticJwksSource;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import org.jspecify.annotations.NonNull;

/**
 * Stands in for the identity provider of a customer: it signs identity assertions (ID-JAG) with a key of its own. In a real
 * deployment the customer runs this part, and the client gets the assertion there. Use it for demonstrations and tests only.
 */
final class SyntheticIdentityProvider {
    static final String ISSUER="https://idp.example/acme";
    private static final String KEY_ID="synthetic-key";
    private final KeyPair keys;
    SyntheticIdentityProvider() throws GeneralSecurityException {
        KeyPairGenerator generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);this.keys=generator.generateKeyPair();
    }
    /** The public key as this provider would publish it at its {@code jwks_uri}. */
    @NonNull JwksSource publishedKeys() {
        RSAPublicKey key=(RSAPublicKey) keys.getPublic();
        String json="{\"keys\":[{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":\""+KEY_ID+"\",\"n\":\""+number(key.getModulus())+"\",\"e\":\""+number(key.getPublicExponent())+"\"}]}";
        if(!(Jwks.fromJsonResult(json) instanceof JwksParseResult.Succeeded parsed)) throw new IllegalStateException("Synthetic keys rejected.");
        return StaticJwksSource.fromJwks(parsed.getJwks());
    }
    /** Says that {@code user} may use {@code client} at {@code resource}, for the next five minutes and for one exchange. */
    @NonNull String assertion(@NonNull String user,@NonNull String client,@NonNull String authorizationServer,@NonNull String resource,
            @NonNull String scopes,@NonNull Instant now) throws GeneralSecurityException {
        String header="{\"alg\":\"RS256\",\"typ\":\"oauth-id-jag+jwt\",\"kid\":\""+KEY_ID+"\"}";
        String claims="{\"iss\":\""+ISSUER+"\",\"sub\":\""+user+"\",\"aud\":\""+authorizationServer+"\",\"client_id\":\""+client+"\",\"resource\":\""+resource
                +"\",\"scope\":\""+scopes+"\",\"jti\":\""+LocalInputs.randomId()+"\",\"iat\":"+now.getEpochSecond()+",\"exp\":"+now.plusSeconds(300).getEpochSecond()+"}";
        return signed(header,claims);
    }
    /** Demonstrates a separate machine registration. Give this fixture an independent key pair. */
    @NonNull String clientAssertion(@NonNull URI issuer,@NonNull Instant now) throws GeneralSecurityException {
        return signed("{\"alg\":\"RS256\",\"typ\":\"client-authentication+jwt\",\"kid\":\""+KEY_ID+"\"}",
                "{\"iss\":\"demo-signer\",\"sub\":\"demo-signer\",\"aud\":\""+issuer+"\",\"jti\":\""+LocalInputs.randomId()
                +"\",\"iat\":"+now.getEpochSecond()+",\"exp\":"+now.plusSeconds(60).getEpochSecond()+"}");
    }
    private @NonNull String signed(@NonNull String header,@NonNull String claims) throws GeneralSecurityException {
        String input=base64(header.getBytes(StandardCharsets.UTF_8))+"."+base64(claims.getBytes(StandardCharsets.UTF_8));
        Signature signature=Signature.getInstance("SHA256withRSA");signature.initSign(keys.getPrivate());signature.update(input.getBytes(StandardCharsets.US_ASCII));
        return input+"."+base64(signature.sign());
    }
    private static @NonNull String number(@NonNull BigInteger value) {
        byte[] bytes=value.toByteArray();return base64(bytes[0]==0?Arrays.copyOfRange(bytes,1,bytes.length):bytes);
    }
    private static @NonNull String base64(byte @NonNull [] bytes) {return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);}
    @Override public @NonNull String toString() {return "SyntheticIdentityProvider{<redacted>}";}
}
