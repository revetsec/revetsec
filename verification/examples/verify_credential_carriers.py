#!/usr/bin/env python3
# Copyright 2026 Revetware LLC. Licensed under Apache-2.0.
"""Compile the actual adapters' package-local field readers with the shared example classifier."""
from pathlib import Path
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
REPO = Path(os.environ.get("MAVEN_REPO", Path.home() / ".m2/repository"))
COMMON = """
import java.util.*;
public final class Fields {
    public static List<String> read(String name, Map<String, List<String>> fields) {
"""
SOKLET = """
        var request = com.soklet.Request.withRawUrl(com.soklet.HttpMethod.POST, "/p%20x/mcp?q=1").headers(fields).build();
        if (!request.getRawPath().equals("/p%20x/mcp")) throw new AssertionError();
        return SokletOAuth.collectHeaderValues(request, name);
"""
SERVLET = """
        var type = API.servlet.http.HttpServletRequest.class;
        var request = (API.servlet.http.HttpServletRequest) java.lang.reflect.Proxy.newProxyInstance(
            type.getClassLoader(), new Class<?>[] {type}, (proxy, method, args) -> switch (method.getName()) {
                case "getHeaders" -> Collections.enumeration(fields.entrySet().stream()
                    .filter(field -> field.getKey().equalsIgnoreCase((String) args[0]))
                    .flatMap(field -> field.getValue().stream()).toList());
                case "getRequestURI" -> "/p%20x/mcp";
                default -> throw new AssertionError(method.getName());
            });
        if (!request.getRequestURI().equals("/p%20x/mcp")) throw new AssertionError();
        return ServletBrowserRequestOrigins.valuesFor(request, name);
"""
CASES = """
package example.issuer;
import java.util.*;
import ADAPTER.Fields;
import static example.issuer.CredentialRoute.*;

final class Check {
    static void check(CredentialRoute expected, List<String> auth, List<String> proofs, boolean enabled) {
        var fields = new LinkedHashMap<String, List<String>>();
        fields.put("Forwarded", List.of("host=ignore.example"));
        if (!auth.isEmpty()) fields.put("aUtHoRiZaTiOn", auth);
        if (!proofs.isEmpty()) fields.put("dPoP", proofs);
        var result = CredentialRoute.select(Fields.read("Authorization", fields), Fields.read("DPoP", fields), enabled);
        if (result != expected) throw new AssertionError(expected + " vs " + result);
    }
    public static void main(String[] args) {
        var none = List.<String>of();
        var proof = List.of("proof");
        var token = List.of("DPoP sample");
        var bearer = List.of("Bearer sample");
        check(ABSENT, none, none, true);
        check(MALFORMED, none, proof, true);
        check(MALFORMED, bearer, proof, true);
        check(BEARER, bearer, none, true);
        check(DPOP, token, proof, true);
        check(DPOP, token, none, true); // Let the issuer report a missing proof.
        check(MALFORMED, token, proof, false);
        check(MALFORMED, List.of("Bearer a, DPoP b"), proof, true);
        check(MALFORMED, List.of("DPoP a","DPoP a"), proof, true);
        check(MALFORMED, List.of("Bearer a","DPoP b"), proof, true);
        check(MALFORMED, token, List.of("proof","proof","proof"), true);
        System.out.println("ADAPTER passed all eleven classifications");
    }
}
"""


def main():
    route = ROOT / "examples/self-issued/src/main/java/example/issuer/CredentialRoute.java"
    for name, framework in [
        ("soklet", "com/soklet/soklet/4.2.0/soklet-4.2.0.jar"),
        ("servlet-jakarta", "jakarta/servlet/jakarta.servlet-api/6.1.0/jakarta.servlet-api-6.1.0.jar"),
        ("servlet-javax", "javax/servlet/javax.servlet-api/4.0.1/javax.servlet-api-4.0.1.jar"),
    ]:
        package = "com.revetsec." + name.replace("-", ".")
        body = SOKLET if name == "soklet" else SERVLET.replace("API", name.split("-")[1])
        entries = [ROOT / "target/classes", ROOT.parent / ("revetsec-" + name) / "target/classes",
                   REPO / framework, REPO / "org/jspecify/jspecify/1.0.1/jspecify-1.0.1.jar"]
        for entry in entries:
            if not entry.exists():
                raise FileNotFoundError(entry)
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            fields = folder / "Fields.java"
            fields.write_text("package " + package + ";" + COMMON + body + "}}")
            check = folder / "Check.java"
            check.write_text(CASES.replace("ADAPTER", package))
            classpath = os.pathsep.join(map(str, [folder, *entries]))
            subprocess.run(["javac", "--release", "21", "-proc:none", "-cp", classpath, "-d", folder,
                            fields, route, check], check=True)
            subprocess.run(["java", "-cp", classpath, "example.issuer.Check"], check=True)


if __name__ == "__main__":
    main()
