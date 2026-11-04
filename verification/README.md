# Rustls publication verification

The Android consumer resolves the published Rustls root coordinate, requires its
Android AAR variant, and checks compile and runtime artifacts independently for
duplicate bytecode. Its three shared tests exercise real protocol ordinals,
alert encoding/decoding, and a public signature containing the actual sibling
PKI UnixTime type. It declares no direct PKI dependency: Rustls must expose it
through its publication metadata.

Run with an existing SDK and a verified published revision:

```sh
./gradlew -p verification/android-consumer verifyAndroidConsumer \
  -PrustlsVersion=<verified-version> \
  -PrustlsRepository=<existing-staging-repository> \
  -PpublishedDependenciesRepository=<verified-sibling-repository> \
  -PconsumerCompileSdk=<installed-sdk> \
  -PconsumerBuildRoot=<owned-build-directory> \
  --offline --no-daemon --max-workers=2 --no-configuration-cache
```

The fixture does not install an SDK or write into producer checkouts. An
unexecuted consumer is not publication acceptance. This Rustls-specific fixture
has not yet run against the new engine-foundation revision.

`sync-android-publication.sh` invokes the existing shared Android publication
planner with this repository as its source. It performs no build or publication.

Swift tests live in `src/swift/swift-test-harness` and exercise real Rustls enum
values through the generated export. Shared Rust tests live in commonTest;
platform compilation and execution results are recorded separately in the
owning repository's build logs.
