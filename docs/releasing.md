# Releasing

Releases are made **only by the owner, or on his explicit word**, and go only to Maven Central. A SNAPSHOT never goes
to Central: the Portal limits monthly publishing, and the `central` profile refuses a SNAPSHOT version or a SNAPSHOT
dependency.

SNAPSHOTs go only to Descoped's AWS CodeArtifact repository, read publicly at `https://maven.descoped.io/`, for
development across repositories. CI's `snapshot` job publishes them after a green build:

- a push to main publishes the current `X.Y.Z-SNAPSHOT`;
- a run by hand on another branch (`gh workflow run ci.yml --ref <branch>`) publishes `X.Y.Z-<branch>-SNAPSHOT`, so
  it never replaces main's;
- a pull request or a tag publishes nothing.

The POM has no `<distributionManagement>`, so `deploy` without a target fails, and a release version can never go
to maven.descoped.io. The job names the target on its command line (`-DaltSnapshotDeploymentRepository`, SNAPSHOTs
only). The publishing endpoint is in no file of this repository: CI assumes the role from the organization secret
`CODEARTIFACT_SNAPSHOTS_ROLE_ARN`, looks up the endpoint, and writes a `settings.xml` with the token bound to the
endpoint's origin; the account and the endpoint are masked in the log.

A release is these things, in this order:

1. **Maven Central**: three artifacts, with sources, Javadoc and GPG signatures: the parent `safe-buffers-project`,
   the library `safe-buffers` and the canary harness `safe-buffers-test-support`. `safe-buffers-coverage` is never
   published (`skipPublishing`, `maven.deploy.skip`). All modules share one version. The `Release` workflow signs
   them with the release signing subkey, uploads them and lets the Portal publish them.
2. **The GitHub release** for the tag `v<version>`, for example `v0.1.0`, with the version's section of
   `CHANGELOG.md` as its notes. A second run of the `Release` workflow (step `github-release`) publishes it once the
   version is on Central.

The tag is the version with a `v`.

## Before a release

- `main` is green: CI (build, tests, Javadoc and the JPMS smoke test, on Linux x86_64 and aarch64), SonarCloud with
  no open issues, and the automated review triaged. `just build` passes on macOS (Homebrew `openssl@3`) and
  `just linux` passes (Linux, where `memfd_secret` is in use). The release runs no tests after `release:prepare`.
- `CHANGELOG.md` has a section `## <version>`, which becomes the GitHub release's notes. Write it for the people who
  use the library: a sentence on what the release brings, the highlights and why they matter, what to do when
  upgrading from the last version, and the main fixes in a line each. Leave out internals; the commits and the docs
  hold the detail.
- The organization secrets the `Release` workflow uses reach this repository: `GPG_SIGNING_KEY` and `GPG_PASSPHRASE`
  (a signing subkey of the owner's key, whose public key with the subkey and the owner's user ID, the email verified
  there, is on `keys.openpgp.org`), `CENTRAL_TOKEN_USER` and `CENTRAL_TOKEN_PASSWORD` (the Central Portal token). A
  dry run checks them without uploading: `gh workflow run release.yml --ref main -f version=<version> -f
  dry_run=true`.
- The Portal's Usage Center (Publishing Settings) has room this month: a release costs 3 of the namespace's
  releases and 36 of its files (each jar module: the jar, sources, Javadoc and POM, each with a signature, an MD5 and
  a SHA-1, 16 files; the parent POM 4). Read the namespace's row under "Usage by Namespace": it has the namespace's
  raised limits, while the overview cards above it show the organisation's standard ones.

## The steps

Set the versions first, for this release; the commands stop on an unset variable instead of passing an empty one:

```sh
version=0.1.0                # the release
next=0.1.1-SNAPSHOT          # the development version after it
```

### 1. Prepare: version, tag

```sh
just release-prepare "${version:?}" "${next:?}"
```

It runs `release:prepare`: it builds and tests on JDK 25, commits the release version, tags it `v$version`, commits
the next SNAPSHOT and pushes both commits and the tag to `main` (a protected `main` needs a bypass for the owner). This
is the release's only test run: its commits carry `[skip ci]`, and CI doesn't run on tags. Then `release:clean`
removes the files it leaves (`release.properties`, `pom.xml.releaseBackup`).

### 2. Maven Central

```sh
just release-central "${version:?}"
```

It runs the `Release` workflow (`.github/workflows/release.yml`) and follows it. The workflow checks out the tag
`v$version` and builds it on JDK 25 with the profiles `central` and `sign`, without tests: every artifact is signed
with the release signing subkey, and the bundle (36 files) is uploaded to the Central Portal. The job waits until the
Portal has validated it, a few minutes, so a rejected bundle fails the run. The Portal then publishes it by itself
(`autoPublish`), in 10 to 60 minutes, with no runner waiting. Publishing is final: a version on Central can never be
changed or removed. A version already on Central is not uploaded again.

### 3. The GitHub release

Once the version is on Maven Central:

```sh
just central "${version:?}" 60
just release-github "${version:?}"
```

`just central` waits up to 60 minutes for the POM on `repo1.maven.org`. `just release-github` runs the step
`github-release`, which checks that `$version` is on `repo1.maven.org` and fails at once if not (run it again
later), then publishes the GitHub release `v$version` with the section `## $version` of `CHANGELOG.md` as its notes.

The build is reproducible (`project.build.outputTimestamp`): the jars are the bytes a rebuild of the tag on JDK 25
gives.

Then set the version in the README's dependency section to the new release, and publish the next SNAPSHOT: neither
the release's commits nor a pull request that changes only Markdown start CI on `main`.

```sh
gh workflow run ci.yml --ref main
```

## If something goes wrong

- **`release:prepare` fails before it pushes**: `just release-rollback`, fix, and prepare again.
- **The upload fails, or the Portal rejects the deployment**: never just run it again; every upload may count
  against the monthly file count. First look in the Portal under Deployments: is there a deployment for the version,
  and in what state? Find the cause and fix it, drop a failed deployment, then run the workflow again. A `401` means
  the Portal token in `CENTRAL_TOKEN_USER` and `CENTRAL_TOKEN_PASSWORD` was not sent or is no longer valid; a
  signature Central rejects, that `keys.openpgp.org` does not serve the subkey (or the owner's user ID).
- **The version is not on Central an hour after the step `central`**: never run that step again before looking in
  the Portal under Deployments. A deployment still publishing finishes by itself; a second upload would count against
  the monthly file count. Once the version is on Central, the step `central` skips the upload.
- **A tag was pushed but nothing is published**: fix forward, or delete the tag and revert the release commits, only
  while nothing for the version is on Central.
- **The GitHub release fails**: fix the cause and run the step `github-release` again; it updates a release it
  created already. It reads the CHANGELOG from the tag, so if the tag has no section for the version, create the
  release by hand: `gh release create v<version> --verify-tag` with the notes.
