"""Run with JDK 21+ after the core tests and both adapter builds."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def run(namespace, archives):
    adapter = ROOT.parent / ("revetsec-servlet-" + namespace)
    pin = json.loads((adapter / "verification/saml-container/runtime.json").read_text())
    name = "apache-tomcat-" + pin["version"]
    archive = archives / (name + ".tar.gz")
    if hashlib.sha512(archive.read_bytes()).hexdigest() != pin["archiveSha512"]:
        raise ValueError("Tomcat archive differs from the adapter pin")
    report = next((ROOT / "target/surefire-reports").glob("TEST-*.xml"))
    tests = ElementTree.parse(report).find(".//property[@name='java.class.path']").get("value")
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        subprocess.run(["tar", "-xf", archive], cwd=work, check=True)
        runtime = work / name
        base = work / "instance"
        base.mkdir()
        cp = os.pathsep.join(map(str, [work, runtime / "bin/tomcat-juli.jar", runtime / "lib/*",
                                      adapter / "target/classes", tests]))
        source = (HERE / "ServletCarrier.java.in").read_text().replace("NAMESPACE", namespace)
        (work / "ServletCarrier.java").write_text(source)
        subprocess.run(["javac", "-proc:none", "-cp", cp, "-d", work, HERE / "IssuerUnderTest.java",
                        "ServletCarrier.java"], cwd=work, check=True)
        subprocess.run(["java", "-cp", cp, "com.revetsec.servlet." + namespace + ".ServletCarrier", base],
                       cwd=work, check=True, timeout=60)


if __name__ == "__main__":
    for api in ("jakarta", "javax"):
        run(api, Path(sys.argv[1]).resolve())
