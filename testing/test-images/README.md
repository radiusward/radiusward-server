# test-images

`TestImages`: the images that tests run next to radiusward (eapol_test, radsecproxy, the TACACS+ clients of
`tacacs-client`, Samba AD), taken from the public package `ghcr.io/radiusward/radiusward-test-images` when the tag of
their current inputs is published, built locally from their Dockerfile otherwise
([docs/testing/strategy.md](../../docs/testing/strategy.md#test-images)).

```java
// ghcr.io/radiusward/radiusward-test-images:radsec-client-<hash>, or a local build of the same inputs
var proxy = new GenericContainer<>(TestImages.image("radsec-client"));
```

- [images.txt](images.txt) lists every image: build context, Dockerfile and the inputs whose content makes the tag's
  hash; `scripts/test-images.sh` reads the same file (`list`, `tag`, `hash`, `inputs`, `platforms`, `ref`,
  `build [--push]`). It also lists `linux-test-base`, `systemd-base` and `interop-debs`, which tests do not ask
  `TestImages` for: `scripts/linux-tests.sh` builds its images on the first two, CI's `build` job installs the
  interop server packages from the third.
- [mirror.txt](mirror.txt) lists the Docker Hub images the tests use; `scripts/test-images.sh mirror` copies them
  into the package as `mirror-<image>`, and CI pulls them from there before its Docker tests (`mirror-pull`), so
  Docker Hub's rate limit does not fail a run.
- `-Dradiusward.test.images=auto` (default) pulls when published, `build` always builds locally, `pull` fails when
  the tag is missing.
- `.github/workflows/test-images.yml` publishes a tag once, when its inputs change, weekly and on demand.
