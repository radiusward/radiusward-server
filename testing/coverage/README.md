# coverage

Aggregate coverage over unit and integration tests of every module, with a floor per module; only with
`-Pcoverage`. CI runs it in the `build` job of `ci.yml` ("verify (Java 25)") as `-Pcoverage,reports,interop`.

```bash
./mvnw -Pcoverage verify -Dradiusward.require.docker=true   # report: testing/coverage/target/site/jacoco-aggregate/
```

- [floors.properties](floors.properties): the minimum line coverage per module (artifactId=ratio) and in total, a few
  points below the measured value. Raise a floor when its module gains tests, never lower it to make a change pass.
- Modules without a floor: `distribution` (main classes, exercised only by `-Pe2e` processes), `test-harness` and
  `test-images` (test support); `protocol`, `test-support` and `test-peers` are in the aggregate report without a
  floor line too.
- [check-floors.sh](check-floors.sh) compares the aggregate `jacoco.csv` against the floors and fails the build below
  one.
- Integration tests (`*IT`) run without the JaCoCo agent in `./mvnw verify` (allocation measurements); this profile
  adds it, so the numbers include them. `radius-codec`, `tacacs-codec` and `radius-dictionary` (90 % each) have their
  own floors in every `./mvnw verify`.
