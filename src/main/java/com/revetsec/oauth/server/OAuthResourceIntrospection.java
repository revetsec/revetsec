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

package com.revetsec.oauth.server;

import com.revetsec.internal.http.Deadline;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.json.JsonObject;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;
import static java.util.Objects.requireNonNull;

/** Registered confidential resource authority before checked access-token claim release; no cache. */
final class OAuthResourceIntrospection {
 private final @NonNull OAuthIssuerTokenStatus status;
 private final @NonNull OAuthServerIngressLimits limits;
 private final int bodyCap, headerCap;
 OAuthResourceIntrospection(@NonNull OAuthIssuerTokenStatus status, @NonNull OAuthServerIngressLimits limits, int bodyCap, int headerCap) {
  this.status = requireNonNull(status); this.limits = requireNonNull(limits);
  if (bodyCap < 4096 || bodyCap > 131072 || headerCap < 1024 || headerCap > 65536) throw OAuthStoreFormat.invalid();
  this.bodyCap = bodyCap; this.headerCap = headerCap;
 }
 /** Resource is trusted endpoint configuration, never token-controlled or inferred from Host. */
 @NonNull OAuthStatusResponse introspect(@NonNull OAuthServerRequest request, @NonNull OAuthServerClientRepository clients,
   @NonNull String resource, @NonNull StaticJwksSource keys, @NonNull Deadline deadline) {
  if (request.endpoint() != OAuthServerRequest.Endpoint.INTROSPECTION) throw OAuthServerRequest.invalid();
  OAuthServerConfiguration.resources(Map.of(resource, Set.of()), 1);
  OAuthServerClientRegistration client = OAuthServerClientAdmission.authenticate(request, clients, deadline, this.limits);
  requireAuthority(client, resource);
  String token = request.required("token");
  String selected = request.value("resource");
  if (selected != null && !resource.equals(selected)) return inactive();
  try {
   return this.status.validate(token, resource, keys, deadline, claims -> {
    var response = JsonObject.builder().put("active", true).put("token_type", OAuthIssuerTokenStatus.binding(claims) == null ? "Bearer" : "DPoP");
    for (var member : claims.getMembers().entrySet()) response.put(member.getKey(), member.getValue());
    return OAuthStatusResponse.prepare(response.build(), this.bodyCap, this.headerCap);
   });
  } catch (OAuthServerAdmissionFailure rejection) {
   if (rejection.reason() != OAuthServerAdmissionFailure.Reason.INVALID_TOKEN) throw rejection;
   OAuthServerClientAdmission.remaining(deadline); return inactive();
  }
 }
 /**
  * Managed issuer lane: recheck provider history using this attempt's admitted authority.
  * @param named the resource that the request names, already known to be one of this issuer's, or null if it names none
  * @param users the issuer's resources for users
  * @param machines for the other resources: accepts only the tokens that clients got for themselves
  */
 @NonNull OAuthStatusResponse introspect(@NonNull OAuthServerRequest request,@NonNull OAuthServerClientRepository clients,@Nullable String named,
   @NonNull Set<@NonNull String> users,@NonNull OAuthClientTokenStatus machines,@NonNull OAuthIssuerKeyLifecycle keys,@NonNull Deadline deadline){
  if(request.endpoint()!=OAuthServerRequest.Endpoint.INTROSPECTION)throw OAuthServerRequest.invalid();
  String token=request.required("token");
  OAuthServerClientRegistration client=OAuthServerClientAdmission.authenticate(request,clients,deadline,this.limits);
  String resource=named!=null ? named : onlyResource(client,candidate->users.contains(candidate) || machines.serves(candidate));
  requireAuthority(client,resource);
  Runnable beforeRetry=()->requireAuthority(OAuthServerClientAdmission.authenticate(request,clients,deadline,this.limits),resource);
  Function<JsonObject,OAuthStatusResponse> active=claims->{
   var response=JsonObject.builder().put("active",true).put("token_type",OAuthIssuerTokenStatus.binding(claims)==null?"Bearer":"DPoP");
   for(var member:claims.getMembers().entrySet())response.put(member.getKey(),member.getValue());
   return OAuthStatusResponse.prepare(response.build(),this.bodyCap,this.headerCap);
  };
  try{
   JsonObject recognized=this.status.recognize(token,resource,keys.recognitionKeys(deadline),deadline);
   if(machines.selectsClient(resource,users.contains(resource),recognized))
    return machines.validate(token,recognized,resource,keys,deadline,beforeRetry,active);
   return this.status.validateRecognized(token,resource,recognized,deadline,(claims,clock)->active.apply(claims),keys,beforeRetry);
  }catch(OAuthServerAdmissionFailure rejection){
   if(rejection.reason()!=OAuthServerAdmissionFailure.Reason.INVALID_TOKEN)throw rejection;
   OAuthServerClientAdmission.remaining(deadline);return inactive();
  }
 }
 /** A request without a resource means the only one that its client may check. The client must say which if there are several. */
 private static @NonNull String onlyResource(@NonNull OAuthServerClientRegistration client,@NonNull Predicate<@NonNull String> configured){
  List<String> permitted=client.getIntrospectionResources().stream().filter(configured).toList();
  if(permitted.isEmpty())throw OAuthServerClientAdmission.failure(OAuthServerAdmissionFailure.Reason.UNAUTHORIZED_CLIENT);
  if(permitted.size()>1)throw OAuthServerClientAdmission.failure(OAuthServerAdmissionFailure.Reason.INVALID_TARGET);
  return permitted.get(0);
 }
 /** The rule of {@link OAuthServerClientRegistration.Builder#build()}, checked again where it protects something. */
 private static void requireAuthority(@NonNull OAuthServerClientRegistration client, @NonNull String resource) {
  if (client.isTokenClient() || !client.getIntrospectionResources().contains(resource))
   throw OAuthServerClientAdmission.failure(OAuthServerAdmissionFailure.Reason.UNAUTHORIZED_CLIENT);
 }
 private @NonNull OAuthStatusResponse inactive() { return OAuthStatusResponse.prepare(JsonObject.builder().put("active", false).build(), this.bodyCap, this.headerCap); }
 @Override public @NonNull String toString() { return "OAuthResourceIntrospection{<redacted>}"; }
}
