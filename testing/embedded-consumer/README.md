# embedded-consumer

A developer's Maven project outside the build (`com.example:nas-tests`), as it uses radiusward in its tests: no
parent, not a module of the reactor, only the published artifacts from a Maven repository. It imports `radiusward-bom`
and uses `radiusward-embedded` and `radiusward-junit` with test scope, next to JUnit and AssertJ, so a dependency the
published POMs forget fails here. `radiusward.version` in its [pom.xml](pom.xml) is the build's own version
(`0.1.0-SNAPSHOT`): it uses the jars that `./mvnw install` put into the local Maven repository.

| Test | What it does |
|---|---|
| `NasTest` | a login and a session from Start to Stop against `EmbeddedRadiusward` in the test's JVM |
| `ExtensionTest` | the same with the JUnit extension: the server and its clients as parameters, closed afterwards |
| `TacacsTest` | a switch's administration through TACACS+: login, a command, accounting |

```bash
./mvnw install -DskipTests
./mvnw -f testing/embedded-consumer/pom.xml verify
```

CI's `e2e` job runs it after installing the published jars.
