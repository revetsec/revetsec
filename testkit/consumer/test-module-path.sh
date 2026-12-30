#!/bin/sh
# Compiles and runs a named module that has only Revetsec and the test kit beside it.
set -eu
cd "$(dirname "$0")"

mvn -B -ntp "$@" org.apache.maven.plugins:maven-dependency-plugin:3.11.0:build-classpath \
    -DincludeGroupIds=com.revetsec -Dmdep.pathSeparator=: -Dmdep.outputFile=target/module-path.txt -Dmdep.regenerateFile=true
module_path=$(cat target/module-path.txt)
if [ "$(printf '%s\n' "$module_path" | tr ':' '\n' | wc -l | tr -d ' ')" != 2 ]; then
  echo "Expected only Revetsec and the test kit, found $module_path" >&2
  exit 1
fi

if [ -n "${JAVA_HOME:-}" ]; then PATH="$JAVA_HOME/bin:$PATH"; fi
rm -rf target/module-consumer
javac --release 17 -Xlint:all,-requires-automatic -Werror --module-path "$module_path" -d target/module-consumer \
    src/module-test/java/module-info.java src/test/java/example/app/KitChecks.java src/module-test/java/example/app/ModuleConsumer.java
java --module-path "target/module-consumer:$module_path" -m example.app.tests/example.app.ModuleConsumer
