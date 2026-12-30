"""Run after core tests with the released 1.2.0 tag and Maven artifact available."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = "15a4e7c15841cf4964616b7d1048fbd9a40c76a2"
JAR = Path.home() / ".m2/repository/com/revetsec/revetsec/1.2.0/revetsec-1.2.0.jar"
DIGEST = "e0538314f7c265cea8242215cfb37cd744d357cac2a9ace74a7f3e25aa1b88d8"


def verify(tmp):
    if sha256(JAR.read_bytes()).hexdigest() != DIGEST:
        raise ValueError("Expected the released Revetsec 1.2.0 binary")
    archive = tmp / "baseline.tar"
    subprocess.run(["git", "archive", "-o", archive, BASE, "src/test/java", "src/test/resources"],
                   cwd=ROOT, check=True)
    subprocess.run(["tar", "-xf", archive], cwd=tmp, check=True)
    report = next((ROOT / "target/surefire-reports").glob("TEST-*.xml"))
    cp = ElementTree.parse(report).find(".//property[@name='java.class.path']").get("value")
    jars = [p for p in cp.split(os.pathsep) if p.endswith(".jar") and "/com/revetsec/" not in p]
    for name in ("fixtures", "reverse", "previous", "current"):
        (tmp / name).mkdir()

    def build(name, production, fixtures, sources):
        dependencies = os.pathsep.join(map(str, [production, fixtures, *jars]))
        subprocess.run(["javac", "-proc:none", "--release", "17", "-cp", dependencies,
                        "-sourcepath", "src/test/java" if name == "previous" else name, "-d", name,
                        *[HERE / (n + ".java") for n in sources.split()]], check=True, cwd=tmp)

        def run(main, *args):
            subprocess.run(["java", "-cp", name + os.pathsep + dependencies,
                            "com.revetsec.oauth." + main, *args], check=True, cwd=tmp)
        return run

    old = build("previous", JAR, "src/test/resources", "Capture PendingCapture Records WireCompare")
    new = build("current", ROOT / "target/classes", ROOT / "target/test-classes", "PendingRound Records WireCompare WireDpop")
    old("server.Capture")
    old("PendingCapture")
    new("PendingRound")
    new("server.Records", "write")
    old("server.Records", "read")
    old("server.WireCompare", "previous")
    new("server.WireCompare", "current")
    new("server.WireDpop")


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        verify(Path(directory))
