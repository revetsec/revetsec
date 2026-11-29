# Copyright 2026 Revetware LLC. Licensed under Apache-2.0.
"""Read exact artifact names for the Maven projects used by local verification."""
import argparse
from pathlib import Path
import re
import xml.etree.ElementTree as ET

EXAMPLES_POM = Path(__file__).resolve().parents[2] / "examples/pom.xml"
NS = {"m": "http://maven.apache.org/POM/4.0.0"}


def version(value):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-.+][a-zA-Z0-9]+)*", value or ""):
        raise ValueError("Expected a literal Maven release or snapshot version")
    return value


def project_version(pom):
    return version(ET.parse(pom).findtext("m:version", namespaces=NS))


def project_jar(pom):
    project = ET.parse(pom).getroot()
    artifact = project.findtext("m:artifactId", namespaces=NS)
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", artifact or ""):
        raise ValueError("Expected a literal Maven artifactId")
    return artifact + "-" + version(project.findtext("m:version", namespaces=NS)) + ".jar"


def example_jars(pom=EXAMPLES_POM, application=None):
    project = ET.parse(pom).getroot()

    def property_version(name, default=None):
        return version(project.findtext("m:properties/m:" + name, default, NS))

    core = property_version("revetsec.version")
    # Earlier examples used the same property for both Revetsec dependencies.
    adapter = property_version("revetsec.soklet.version", core)
    framework = property_version("soklet.version")
    jars = {}
    if application:
        jars["application"] = application + "-" + version(project.findtext("m:version", namespaces=NS)) + ".jar"
    jars.update(core="revetsec-" + core + ".jar", adapter="revetsec-soklet-" + adapter + ".jar",
                framework="soklet-" + framework + ".jar")
    return jars


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("pom", type=Path)
    cli.add_argument("dependency", nargs="?", choices=["core", "adapter", "framework"])
    args = cli.parse_args()
    print(example_jars(args.pom)[args.dependency] if args.dependency else project_jar(args.pom))
