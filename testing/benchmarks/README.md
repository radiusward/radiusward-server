# benchmarks

JMH benchmarks of the codecs on the RADIUS server's hot path. Not part of the default build.

| Class | Benchmarks |
|---|---|
| `CodecBenchmark` | RADIUS: `verifyMessageAuthenticator`, `signAccessAccept`, `validate`, `verifyAuthenticator`, `extract`, `encodeResponse`, `fullReceivePath` |
| `TacacsCodecBenchmark` | TACACS+ on a command authorization: `decode`, `authorizeObfuscated` |

```bash
./mvnw -Pbench -pl testing/benchmarks -am package -DskipTests
java -jar testing/benchmarks/target/benchmarks.jar                 # all
java -jar testing/benchmarks/target/benchmarks.jar fullReceivePath -prof gc
scripts/bench.py --jmh                                              # with the benchmark ladders, into one JSON
```

Current numbers and how runs are compared: [docs/testing/benchmarks.md](../../docs/testing/benchmarks.md).
