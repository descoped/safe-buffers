#!/usr/bin/env bash
# JPMS consumer smoke test. Builds the jars and copies the runtime dependencies (there are none), then runs an
# application module that requires io.descoped.safe:
#
# - on the module path and on the class path, with native access;
# - on both without native access, where guarded memory must refuse to start, never run unguarded.
#
# It also prints the module descriptors and checks with jdeps that each module declares exactly the `requires` it
# needs.
set -euo pipefail

root=$(cd "$(dirname "$0")/../../.." && pwd)
it="$root/src/it/consumer"
out="$root/target/it-consumer"
cd "$root"
# The baseline release, as CI and the POM use it.
release=$(cat .java-version)

rm -rf "$out"
mkdir -p "$out/lib" "$out/classes"

# One build, so the reactor resolves the modules' own jars: package them, then copy every runtime dependency.
./mvnw --batch-mode --no-transfer-progress --quiet package -DskipTests \
    dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory="$out/lib"
version=$(sed -n 's/^version=//p' safe-buffers/target/maven-archiver/pom.properties)
modules="safe-buffers safe-buffers-test-support"
for module in $modules; do
    cp "$module/target/$module-$version.jar" "$out/lib/"
done
# JSpecify is the library's optional, compile-only dependency: no user has it, so neither does the consumer. Only
# jdeps, which checks the library itself, gets it.
mkdir -p "$out/compile-only"
mv "$out"/lib/jspecify-*.jar "$out/compile-only/"
if [ -n "$(ls "$out/lib" | grep -v '^safe-buffers' || true)" ]; then
    echo "Unexpected runtime dependencies: $(ls "$out/lib")"
    exit 1
fi

javac --release "$release" -Xlint:all -Werror --module-path "$out/lib" --module-source-path "$it/src" \
    -d "$out/classes" $(find "$it/src" -name '*.java')

echo "== module descriptors"
for module in $modules; do
    jar --describe-module --file "$out/lib/$module-$version.jar"
done

echo "== jdeps: requires that are missing or unused"
jdeps --multi-release "$release" --module-path "$out/lib:$out/compile-only" --check \
    io.descoped.safe,io.descoped.safe.test.support

echo "== module path"
java --enable-native-access=io.descoped.safe --module-path "$out/lib:$out/classes" \
    --module consumer/consumer.Main module

echo "== class path"
java --enable-native-access=ALL-UNNAMED --class-path "$out/lib/*:$out/classes/consumer" consumer.Main classpath

# Without the flag, guarded memory must refuse to start, never run unguarded.
echo "== without native access"
java --module-path "$out/lib:$out/classes" --module consumer/consumer.Main module-without-native-access
java --class-path "$out/lib/*:$out/classes/consumer" consumer.Main classpath-without-native-access
