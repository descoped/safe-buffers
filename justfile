# safe-buffers development recipes. Run `just` to list them.
#
# Everything here builds, tests or reads, except the release recipes, which run only on the owner's word
# (the owner's release procedure). Other publishing (push, pull request, merge, comment) is not a recipe.

set shell := ["bash", "-euo", "pipefail", "-c"]
set quiet

# The JDK of the version in .java-version: the first of JAVA_HOME, macOS's java_home, Homebrew's openjdk@<version>
# and the usual Linux paths that is that version; JAVA_HOME as it is if none is. Every recipe that builds checks it
# against .java-version first (_jdk).
export JAVA_HOME := `v=$(cat .java-version); for h in "${JAVA_HOME:-}" "$(/usr/libexec/java_home -v "$v" 2>/dev/null)" "/opt/homebrew/opt/openjdk@$v/libexec/openjdk.jdk/Contents/Home" "/usr/lib/jvm/temurin-$v-jdk" "/usr/lib/jvm/java-$v-openjdk-amd64" "/usr/lib/jvm/java-$v-openjdk-arm64"; do [ -n "$h" ] && [ -x "$h/bin/java" ] && [ "$("$h/bin/java" -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java.specification.version = //p')" = "$v" ] && { echo "$h"; exit 0; }; done; echo "${JAVA_HOME:-}"`
# Its tools first on the PATH: the smoke test runs javac, jar and jdeps.
export PATH := if JAVA_HOME == "" { env("PATH") } else { JAVA_HOME + "/bin:" + env("PATH") }

# The SonarCloud project, one for the whole reactor.
sonar_project := "descoped_safe-buffers"
# The newest JDK, as CI's job newest-jdk: bumped with it when a JDK is released.
newest_jdk := "27"
# Where recipes keep their logs.
logs := "target/just"
# The capabilities (io.descoped.safe.crypto.Capability) each OpenSSL must have, as CI's jobs name them.
openssl30 := "RANDOM,SHA_256,AES_256_GCM,PBKDF2,RSA,EC_P256,EC_P384,ED25519,TLS"
openssl35 := openssl30 + ",ARGON2ID,ML_DSA,HYBRID_TLS,HYBRID_TLS_ML_KEM_1024"
# OpenSSL 3.5 with its FIPS provider as the only one: no Argon2id.
fips := openssl30 + ",ML_DSA,HYBRID_TLS,HYBRID_TLS_ML_KEM_1024"

default:
    just --list --unsorted

# ---------------------------------------------------------------- Build and test

# Compile with -Xlint:all -Werror and run every test
build: _jdk
    ./mvnw -B verify

# Everything CI checks: build, tests, Javadoc with doclint, and the JPMS smoke test
check: _jdk
    ./mvnw -B verify javadoc:javadoc
    if [ -x src/it/consumer/run.sh ]; then src/it/consumer/run.sh; fi

# Tests of one module and what it needs, optionally one test pattern. Usage: just test safe-buffers [SecretMemory*]
test module tests="": _jdk
    ./mvnw -B verify -pl {{module}} -am -Djacoco.skip=true \
        {{ if tests == "" { "" } else { "-Dsurefire.failIfNoSpecifiedTests=false -Dtest='" + tests + "'" } }}

# Run a test pattern N times; one result per run, tests:failures+errors (flakiness). Usage: just repeat <module> <pattern> [n]
repeat module tests times="10": _jdk
    mkdir -p {{logs}}
    ./mvnw -B -q install -pl {{module}} -am -DskipTests > {{logs}}/install.log 2>&1 || { cat {{logs}}/install.log; exit 1; }
    for i in $(seq 1 {{times}}); do \
        ./mvnw -B -o verify -pl {{module}} -Djacoco.skip=true -Dsurefire.failIfNoSpecifiedTests=false \
            -Dtest='{{tests}}' > {{logs}}/repeat.log 2>&1 || true; \
        grep -E 'Tests run:.*in ' {{logs}}/repeat.log | sed -E 's/.*Tests run: ([0-9]+), Failures: ([0-9]+), Errors: ([0-9]+).*/\1:\2+\3/' \
            | tr '\n' ' ' || printf 'build-failed '; \
    done; echo

# Native memory over many decryptions, half failing: the resident size must stay flat (SoakTest). Usage: just soak [calls]
soak calls="1000000": _jdk
    ./mvnw -B verify -pl safe-buffers -Djacoco.skip=true -DexcludedGroups= -Dgroups=soak -Dsoak.calls={{calls}} \
        -Dsurefire.failIfNoSpecifiedTests=false -Dtest=SoakTest

# JaCoCo coverage per module (<module>/target/site/jacoco); with a module, its line and branch totals and each class
coverage module="": _jdk
    ./mvnw -B -q verify -P coverage
    if [ -n "{{module}}" ]; then \
        awk -F, 'NR>1 {l+=$9; L+=$8+$9; b+=$7; B+=$6+$7; printf "  %s: lines %d/%d branches %d/%d\n", $3, $9, $8+$9, $7, $6+$7} \
            END {printf "{{module}}: lines %d/%d (%.1f%%) branches %d/%d (%.1f%%)\n", l, L, L ? 100*l/L : 0, b, B, B ? 100*b/B : 0}' \
            {{module}}/target/site/jacoco/jacoco.csv; \
    fi

# The JPMS smoke test: the library on the module path and the class path, with and without native access, and jdeps
smoke: _jdk
    src/it/consumer/run.sh

# Tests on Linux in Docker (Ubuntu 26.04, OpenSSL 3.5), where memfd_secret is in use, with the pinned Maven. Usage: just linux [modules] [tests]
linux modules="safe-buffers,safe-buffers-test-support" tests="": (_docker `cat .java-version` "resolute" openssl35 modules tests)

# The same on OpenSSL 3.0 (Ubuntu 24.04), the library's floor, as CI's Build jobs. Usage: just linux-openssl30 [modules] [tests]
linux-openssl30 modules="safe-buffers,safe-buffers-test-support" tests="": (_docker `cat .java-version` "noble" openssl30 modules tests)

# The provider is built once into a Docker volume, by src/it/fips/provider.sh.
# The same on OpenSSL 3.5 with its FIPS provider as the only one, as CI's FIPS job. Usage: just linux-fips [modules] [tests]
linux-fips modules="safe-buffers,safe-buffers-test-support" tests="":
    docker run --rm -v "$PWD":/src:ro -v safe-buffers-m2:/root/.m2 -v safe-buffers-fips:/opt/fips \
        -e SAFE_BUFFERS_EXPECT_CAPABILITIES={{fips}} -e SAFE_BUFFERS_FIPS=true \
        maven:3-eclipse-temurin-`cat .java-version`-resolute bash -c \
        'set -o pipefail; (apt-get update -qq && apt-get install -y -qq unzip) >/dev/null 2>&1; \
        /src/src/it/fips/provider.sh /opt/fips > /tmp/fips.log 2>&1 || { cat /tmp/fips.log; exit 1; }; grep -E "^FIPS provider|signed by" /tmp/fips.log; \
        cp -r /src /w && cd /w && rm -rf */target target; \
        OPENSSL_CONF=/opt/fips/openssl.cnf OPENSSL_MODULES=/opt/fips ./mvnw -B verify -pl {{modules}} -am -Djacoco.skip=true \
        {{ if tests == "" { "" } else { "-Dsurefire.failIfNoSpecifiedTests=false -Dtest=" + tests } }} > /tmp/build.log 2>&1; rc=$?; \
        grep -E "Tests run:.*in |FAIL|ERROR\]|BUILD|available \[" /tmp/build.log; exit $rc'

# The same in Docker on the newest JDK, the JDK of CI's job newest-jdk. Usage: just linux-newest [modules] [tests]
linux-newest modules="safe-buffers,safe-buffers-test-support" tests="": (_docker newest_jdk "resolute" openssl35 modules tests)

# The image's Ubuntu (its OpenSSL) is named, never left to the tag's default, and so are the capabilities it must have
# (CapabilityTest): an image that moves to another OpenSSL fails instead of changing what is tested.
_docker jdk ubuntu capabilities modules tests:
    # The wrapper needs unzip: without it, it downloads the .tar.gz and checks it against the .zip's checksum.
    docker run --rm -v "$PWD":/src:ro -v safe-buffers-m2:/root/.m2 -e SAFE_BUFFERS_EXPECT_CAPABILITIES={{capabilities}} \
        maven:3-eclipse-temurin-{{jdk}}-{{ubuntu}} bash -c \
        'set -o pipefail; (apt-get update -qq && apt-get install -y -qq unzip) >/dev/null 2>&1; \
        cp -r /src /w && cd /w && rm -rf */target target; \
        ./mvnw -B verify -pl {{modules}} -am -Djacoco.skip=true \
        {{ if tests == "" { "" } else { "-Dsurefire.failIfNoSpecifiedTests=false -Dtest=" + tests } }} > /tmp/build.log 2>&1; rc=$?; \
        grep -E "Tests run:.*in |FAIL|ERROR\]|BUILD" /tmp/build.log; exit $rc'

# Remove build output
clean:
    ./mvnw -B -q clean
    rm -rf target/it-consumer {{logs}}

# Fails unless the JDK in use is the baseline in .java-version
_jdk:
    want=$(cat .java-version); \
    have=$(java -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java.specification.version = //p'); \
    [ "$have" = "$want" ] || { echo "JDK $want is needed (.java-version), not '${have:-none}': set JAVA_HOME"; exit 1; }

# ---------------------------------------------------------------- Release (only on the owner's word)

# MAVEN_SKIP_RC: no ~/.mavenrc, so prepare loads no credentials.
# Step 1: build and test, commit the release, tag v<version>, commit <next>, push. Usage: just release-prepare 0.1.0 0.1.1-SNAPSHOT
release-prepare version next: _jdk
    MAVEN_SKIP_RC=1 ./mvnw -B release:prepare -DreleaseVersion={{version}} -DdevelopmentVersion={{next}}
    MAVEN_SKIP_RC=1 ./mvnw -B -q release:clean

# Undo a release:prepare that failed before it pushed
release-rollback: _jdk
    MAVEN_SKIP_RC=1 ./mvnw -B release:rollback
    MAVEN_SKIP_RC=1 ./mvnw -B -q release:clean

# Step 2: the Release workflow signs the tag's build and uploads it to the Central Portal, which publishes it; follows the run
release-central version:
    just _release-run {{version}} central

# Whether a version is on Maven Central (repo1) yet; with minutes, waits up to that long. Usage: just central 0.1.0 [45]
central version minutes="0":
    [[ "{{minutes}}" =~ ^[0-9]+$ ]] || { echo "minutes must be a whole number, e.g. just central 0.1.0 45"; exit 2; }; \
    url=https://repo1.maven.org/maven2/io/descoped/safe/safe-buffers/{{version}}/safe-buffers-{{version}}.pom; \
    end=$(( $(date +%s) + {{minutes}} * 60 )); \
    while :; do \
        code=$(curl -s -o /dev/null -w '%{http_code}' "$url"); \
        if [ "$code" = 200 ]; then echo "{{version}} is on Maven Central"; exit 0; fi; \
        [ "$(date +%s)" -lt "$end" ] || { echo "{{version}} is not on Maven Central yet (HTTP $code)"; exit 1; }; \
        sleep 30; \
    done

# Step 3: the GitHub release from CHANGELOG.md's section, once the version is on Central; follows the run
release-github version:
    just _release-run {{version}} github-release

# Runs a step of the Release workflow and follows that run, not an older one
_release-run version step:
    before=$(gh run list --workflow release.yml --event workflow_dispatch -L 1 --json databaseId -q '.[0].databaseId // ""'); \
    gh workflow run release.yml -f version={{version}} -f step={{step}}; \
    for i in $(seq 1 30); do \
        run=$(gh run list --workflow release.yml --event workflow_dispatch -L 1 --json databaseId -q '.[0].databaseId // ""'); \
        [ -n "$run" ] && [ "$run" != "$before" ] && break; run=""; sleep 2; \
    done; \
    [ -n "$run" ] || { echo "The Release run did not start within a minute"; exit 1; }; \
    gh run watch "$run" --exit-status --interval 10

# ---------------------------------------------------------------- Pull requests (read only)

# A pull request's checks
checks pr:
    gh pr checks {{pr}} || true

# Wait until no check of a pull request is pending (at most 30 minutes), then show them
wait pr:
    for i in $(seq 1 60); do \
        out=$(gh pr checks {{pr}} 2>&1 || true); \
        if [ "$i" -ge 6 ] && grep -q "no checks reported" <<< "$out"; then echo "$out"; exit 0; fi; \
        if ! grep -q "no checks reported" <<< "$out" && ! grep -qE "\s(pending|queued|in_progress)\s" <<< "$out"; then \
            cut -f1,2 <<< "$out"; exit 0; \
        fi; \
        sleep 30; \
    done; echo "Still pending after 30 minutes"; gh pr checks {{pr}} | cut -f1,2 || true; exit 1

# The Claude review on a pull request
review pr:
    gh pr view {{pr}} --json comments -q '.comments[] | select(.author.login=="claude") | .body'

# SonarCloud on a pull request: the quality gate and the open issues (the token from ~/.sonar-token, never on a command line)
sonar pr:
    mkdir -p {{logs}}
    code=$(printf 'user = "%s:"\n' "$(< ~/.sonar-token)" | curl -s -K - -o {{logs}}/gate.json -w '%{http_code}' \
        "https://sonarcloud.io/api/qualitygates/project_status?projectKey={{sonar_project}}&pullRequest={{pr}}"); \
    case "$code" in \
        200) ;; \
        401|403) echo "SonarCloud refused the token in ~/.sonar-token (HTTP $code)"; exit 1 ;; \
        404) echo "No SonarCloud analysis of pull request {{pr}}: not done yet, or docs only (no CI)"; exit 1 ;; \
        *) echo "SonarCloud answered HTTP $code"; exit 1 ;; \
    esac
    python3 -c "import json; d=json.load(open('{{logs}}/gate.json'))['projectStatus']; print('gate', d['status'], [(c['metricKey'], c.get('actualValue')) for c in d['conditions'] if c['status'] != 'OK' or 'coverage' in c['metricKey']])"
    printf 'user = "%s:"\n' "$(< ~/.sonar-token)" | curl -sf -K - -o {{logs}}/issues.json \
        "https://sonarcloud.io/api/issues/search?componentKeys={{sonar_project}}&pullRequest={{pr}}&resolved=false&ps=100"
    python3 -c "import json; d=json.load(open('{{logs}}/issues.json')); print('issues', d['total']); [print(' ', i['severity'], i['component'].split('/')[-1] + ':' + str(i.get('line')), i['rule'], i['message']) for i in d['issues']]"

# The failing lines of a CI run's log. Usage: just ci-log <run id>
ci-log run:
    gh run view {{run}} --log-failed | grep -E "ERROR|FAIL|Tests run:.*Fail|expected" | head -40 || true
