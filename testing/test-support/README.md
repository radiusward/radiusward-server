# test-support

Waits, free ports, report steps and the shipped configuration for every module's tests; test infrastructure, never
shipped. No dependencies on radiusward, so any module can use it; its only dependency is `allure-java-commons`.

| Class | What it does |
|---|---|
| `Await` | waiting for something to become true instead of a fixed sleep: `until` (a condition), `value` (the first non-null result), `succeeds` (an action retried until it no longer throws) ([strategy](../../docs/testing/strategy.md#waiting-in-tests)) |
| `Ports` | free ports below the ephemeral ranges: `freePortBase(members)` for a cluster (20000–32205, each member's 6 UDP ports at `base + 100 * member`), `freePort()` for one port (10000–19999), handed out in turn so a JVM never gets the same one twice before its whole share has been handed out (a test draws several and binds them later); when test classes run in several JVMs (`radiusward.fork`, set from the fork number), each JVM draws from its own quarter of the ranges |
| `Reports` | steps and attachments for the published test reports ([ADR 0064](../../docs/adr/0064-test-reports.md)): `step`, `attach`; recorded only with `-Preports`, otherwise a step just runs its body |
| `ShippedConfig` | the configuration files radiusward ships, for tests that read them as the processes do: `root()`, `copy(source, target)` with the containers' paths moved into the test's directory, `composeEnv(...)` (the environment a Compose file gives its services) |

```java
int base = Ports.freePortBase(3);
Await.until(Duration.ofSeconds(10), "the log written", () -> Files.exists(log));
```

Tests: `AwaitTest`, `PortsTest`, `ShippedConfigTest`.
