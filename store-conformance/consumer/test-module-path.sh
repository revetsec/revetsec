#!/bin/sh
set -eu
cd "$(dirname "$0")"

mvn -B -ntp "$@" org.apache.maven.plugins:maven-dependency-plugin:3.11.0:build-classpath \
    -Dmdep.outputFile=target/module-path.txt -Dmdep.regenerateFile=true
module_path=$(cat target/module-path.txt)
javac --release 17 --module-path "$module_path" -d target/module-consumer \
    src/module-test/java/module-info.java src/module-test/java/example/stores/ModuleConsumer.java \
    src/test/java/example/stores/*Tests.java ../../src/test/java/com/revetsec/testing/ScriptedOAuthStore.java \
    ../../examples/delegated-refresh/src/main/java/com/revetsec/examples/delegation/FileFamily.java \
    ../../examples/delegated-refresh/src/main/java/com/revetsec/examples/delegation/MemoryFamilies.java
java --module-path "target/module-consumer:$module_path" -m example.store.contracts/example.stores.ModuleConsumer
