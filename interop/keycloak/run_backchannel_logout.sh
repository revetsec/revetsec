#!/usr/bin/env bash
# Copyright 2026 Revetware LLC.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/../.." && pwd)
jar_path=${1:?Pass the path of the core JAR under test}
core_jar=$(cd "$(dirname "$jar_path")" && pwd)/$(basename "$jar_path")
test -r "$core_jar"
work=$(mktemp -d "${TMPDIR:-/tmp}/revetsec-backchannel.XXXXXX")
name="revetsec-bcl-${work##*.}"
kc="${name}-kc"
rp="${name}-rp"
trap 'docker rm -f "$rp" "$kc" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
# Fixed credentials and test-only HTTP receiver stay inside this private loopback network namespace.
python3 - "$root/interop/keycloak/revetsec-test-realm.json" "$work/realm.json" <<'PY'
import json, pathlib, sys
realm = json.loads(pathlib.Path(sys.argv[1]).read_text())
client = next(c for c in realm["clients"] if c["clientId"] == "revetsec-test-client")
client["attributes"]["backchannel.logout.url"] = "http://127.0.0.1:8787/backchannel"
client["attributes"]["backchannel.logout.session.required"] = "true"
user = next(u for u in realm["users"] if u["username"] == "test-user")
user["id"] = "00000000-0000-4000-8000-000000000001"
pathlib.Path(sys.argv[2]).write_text(json.dumps(realm))
PY
python3 "$root/verification/render-java-source.py" "$root/interop/keycloak/BackChannelLogoutProbe.java" "$work/BackChannelLogoutProbe.java"
chmod 644 "$work/realm.json" "$work/BackChannelLogoutProbe.java"
tls="$root/src/test/resources/tls"
docker run --pull never -d --name "$kc" --network none \
  -v "$tls:/tls:ro" -v "$work/realm.json:/opt/keycloak/data/import/realm.json:ro" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=fixture -e KC_BOOTSTRAP_ADMIN_PASSWORD=fixture-password \
  quay.io/keycloak/keycloak@sha256:a78d6b79572168cb25886b80a8b5b8d4ed4390743e3eecb810538683e209dd6b \
  start --db=dev-file --hostname-strict=false --http-enabled=false --https-port=8444 \
  --https-certificate-file=/tls/server.pem --https-certificate-key-file=/tls/server-key.pem --import-realm >/dev/null
docker run --pull never -d --name "$rp" --network "container:$kc" \
  -v "$work/BackChannelLogoutProbe.java:/test/BackChannelLogoutProbe.java:ro" \
  -v "$core_jar:/test/core.jar:ro" -v "$tls/truststore.p12:/test/truststore.p12:ro" \
  amazoncorretto@sha256:1a307926702559b0086a5c4d339eaafa9c992b3e8ba54201ac8ebbde31d22f0b \
  java -Djavax.net.ssl.trustStore=/test/truststore.p12 -Djavax.net.ssl.trustStorePassword=changeit \
  -cp /test/core.jar /test/BackChannelLogoutProbe.java >/dev/null
for ((i=0;i<150;i++)); do
  if docker logs "$rp" 2>&1 | grep -Fqx LOCAL_SESSION_ACTIVE; then break; fi
  if [[ $(docker inspect --format '{{.State.Running}}' "$rp") != true ]]; then docker logs "$rp"; exit 1; fi
  sleep 1
done
docker logs "$rp" 2>&1 | grep -Fqx LOCAL_SESSION_ACTIVE
docker exec "$kc" /opt/keycloak/bin/kcadm.sh create users/00000000-0000-4000-8000-000000000001/logout \
  -r revetsec-test --no-config --server https://localhost:8444 --realm master --user fixture \
  --password fixture-password --truststore /tls/truststore.p12 --trustpass changeit
test "$(docker wait "$rp")" = 0 || { docker logs "$rp"; exit 1; }
docker logs "$rp" | grep -Fx KEYCLOAK_BACKCHANNEL_LOGOUT_PASSED
