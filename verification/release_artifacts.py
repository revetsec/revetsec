#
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
#

"""Release identities and the published store kit's Maven dependency graph."""

DEFAULT_REPOSITORY = "https://repo.maven.apache.org/maven2"
CANONICAL_REPOSITORIES = (DEFAULT_REPOSITORY, "https://repo1.maven.org/maven2")

CORE = "revetsec"
STORE_KIT = "revetsec-store-conformance"
REPOSITORIES = (CORE, "revetsec-soklet", "revetsec-servlet-jakarta", "revetsec-servlet-javax")
ARTIFACTS = (*REPOSITORIES, STORE_KIT)

JUNIT_VERSION = "6.1.3"
JUNIT_API = f"org.junit.jupiter:junit-jupiter-api:{JUNIT_VERSION}"
JUNIT_COMMONS = f"org.junit.platform:junit-platform-commons:{JUNIT_VERSION}"
OPENTEST4J = "org.opentest4j:opentest4j:1.3.0"
APIGUARDIAN = "org.apiguardian:apiguardian-api:1.1.2"
JSPECIFY = "org.jspecify:jspecify:1.0.0"


def source_repository(artifact_id):
    return CORE if artifact_id == STORE_KIT else artifact_id


def kit_dependencies(version):
    return {
        "com.revetsec:revetsec": {"version": version, "scope": "compile"},
        "org.junit.jupiter:junit-jupiter-api": {"version": JUNIT_VERSION, "scope": "compile"},
    }


def kit_dependency_graph(version):
    core = f"com.revetsec:{CORE}:{version}"
    return {
        f"com.revetsec:{STORE_KIT}:{version}": (core, JUNIT_API),
        core: (),
        JUNIT_API: (OPENTEST4J, JUNIT_COMMONS, APIGUARDIAN, JSPECIFY),
        JUNIT_COMMONS: (APIGUARDIAN, JSPECIFY),
        OPENTEST4J: (),
        APIGUARDIAN: (),
        JSPECIFY: (),
    }


def kit_classpath(version):
    return tuple(kit_dependency_graph(version))
