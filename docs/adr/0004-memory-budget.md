# ADR 0004: 1 GiB default memory profile

Status: Accepted (2026-11-07). Amended in Phase 2 with measurements.

## Context
The product should run in small containers. Aeron and JVM defaults (64 MB term buffers, unbounded
metaspace, 25 % heap) easily exceed 1 GiB per node.

## Decision
Ship profiles, default **small**:

| | small (default) | standard | large |
|---|---|---|---|
| cluster node limit | 1 GiB | 2 GiB | 4 GiB+ |
| heap | ~256 MB | ~768 MB | ~2 GB |
| direct memory (session state, ADR 0012) | 576 MB | 1.5 GB | 5 GB |
| Aeron term length | 1–4 MB | 8 MB | 16–64 MB |
| media driver threading | SHARED | SHARED_NETWORK | DEDICATED |
| idle strategy | backoff / sleeping | backoff | busy-spin |
| RADIUS server limit | 512 MiB (384 MiB until 2026-11-22) | 512 MiB | 1 GiB |

Budget for a small node: Aeron buffers in `/dev/shm` ~64–100 MB, heap ~256 MB, session state off-heap up to
~460 MB at 2M sessions (member and replica, ADR 0012, 0036), metaspace + code cache
~100 MB, threads/native ~50 MB, page-cache headroom ~150 MB. Rules: zero allocation in steady state,
primitive collections, streamed snapshots, explicit JVM flags (`-Xmx`, `MaxMetaspaceSize`,
`ReservedCodeCacheSize`, `MaxDirectMemorySize`), G1.

## Consequences
- Small profile handles ~1–2M concurrent sessions per node; the reference load (500k) uses ~40 MB of
  session state (~48 MB since state version 6 keeps each session's user and device for simultaneous use,
  ADR 0023: +16 bytes per session, ~+32 MB at 2M sessions). State version 7 keeps each session's identifying
  attributes for CoA (ADR 0036). Since then the whole store is off-heap: ~168 bytes per session on a member, ~72 in
  the exporter's replica; heap and direct memory are set per profile (standard and large estimated, not measured).
- Measured again 2026-11-10 (`OverloadIT`, state version 7 active, 2M sessions with identities): members at most
  688 / 630 / **883 MiB** unreclaimable of 1 GiB (the highest is the exporter's lease owner: replica and PostgreSQL
  batches), RADIUS servers at most 320 MiB of 384 MiB; no OOM kill. `StateFootprintIT` guards the state's share (heap
  < 128 MiB, direct < 512 MiB at 2M) in seconds.
- Measured again 2026-12-08 with realistic packets (`OverloadIT`, state version 9, every record with a Cisco BNG's 16
  vendor attributes: 3.0 GB of log against 0.58 GB with plain records), two runs: members at most **917** / 643 / 606 and
  721 / 878 / 634 MiB unreclaimable of 1 GiB (plain records the same night: at most 824–880 MiB), RADIUS servers
  at most 254 MiB of 384 MiB; no OOM kill, every record acknowledged. The session store's slots have a fixed size;
  what grows is the log (page cache, reclaimable) and the exporter's batches on the lease owner. About 100 MiB of
  headroom remains on the exporting member at the profile's maximum.
- Measured in Phase 2 (`OverloadIT`: containers limited to 1 GiB / 384 MiB, 2M sessions, 48k requests/s
  offered for 2 min, ~32k/s served): members at most **448 MiB** heap + native + `/dev/shm` (the rest of the
  1 GiB is page cache, reclaimable), RADIUS servers at most **321 MiB** of 384 MiB; no OOM kill. The small profile
  holds its 2M-session maximum within 1 GiB.
- Measured 2026-11-22 (a leader killed at 24,000 requests/s in the Compose stack): a RADIUS server reached about
  385 MiB (272 MiB of its own, 90 MiB of Aeron buffers in `/dev/shm`, the rest mapped files) and the Compose health
  check, `radiusward probe`, started a second JVM in the same container; the kernel killed the server for exceeding
  384 MiB, and Docker restarted it 7 s later. Since then the RADIUS server's Compose limit is 512 MiB and the health
  checks read `/ready` with bash, not a JVM. `OverloadIT` measures without a health check and without a failover.
- The RADIUS server has the least headroom (~16 % at 384 MiB): response cache (~340k entries at that rate) and
  1.25 KiB per pending slot for stored commands (ADR 0011). Since 2026-12-07 both give their memory back: the
  pending slots' storage is allocated as slots are first used, and the response cache shrinks once a burst's
  entries have expired (below an eighth of its capacity).
- Measured 2026-12-07 with that, the small profile's RADIUS server heap went from 192m to 128m (the container limits
  stay, the difference is headroom). Live heap after a full GC: 27 MiB idle, 56 MiB right after a burst of 6,000
  accounting requests/s, 53–54 MiB with 240 RadSec connections carrying accounting and Access-Requests. With 128m: a
  leader killed under 12,000 requests/s answered every request with no full GC and peak memory 267 MiB per server
  (310 MiB with 192m); 8,000 accounting + 1,000 Access-Requests/s peaked at 257–265 MiB (284–304 MiB), the longest
  pause 16 ms (51 ms).
- Since 2026-12-28 the response cache is limited by number as well as by time (small: 262,144 answers, 12 MiB; ADR 0011).
  Before, a RADIUS server offered 32,000 requests/s filled its 128m heap within half a minute and stopped.
- Profiles appear as Helm values and compose files.
