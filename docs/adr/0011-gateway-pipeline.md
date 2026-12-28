# ADR 0011: RADIUS server pipeline — ring buffers, stateless response cache, resubmission

Status: Accepted (2026-11-08). Refines ADR 0006. Amended in Phase 2: resubmit on a new leader. Renamed by [ADR 0067](0067-the-radius-server.md) (it said gateway).

## Context
The RADIUS server must never block, never allocate per packet, keep working through leader elections and answer
retransmits quickly.

## Decision
- **Two agents** (`UdpAgent`, `ClusterClientAgent`) on one thread (small profile) or two, connected by two
  Agrona `OneToOneRingBuffer`s carrying SBE bytes — zero-copy and allocation-free. The LMAX Disruptor is not
  used here; it is used only inside Log4j2 (ADR 0013).
- **Response cache** (RFC 5080) keyed by source address, port, Identifier and Request Authenticator stores
  only a state: `PENDING` (with the correlation id) or `COMMITTED`. The Accounting-Response is deterministic,
  so a COMMITTED retransmit is answered by re-encoding it from the incoming packet (~48 bytes per entry; limited
  since 2026-12-28, see below).
- **Pending slab**: preallocated slots hold what the response needs (sender, Identifier, Request
  Authenticator, Proxy-State, Message-Authenticator flag); correlation id = slot + generation.
- **Resubmission**: a retransmit of a request pending longer than `server.retransmit.resubmit.after`
  (default 1 s) is submitted again. Commands offered to a leader that died before committing are lost;
  without this the RADIUS server would swallow every retransmit until its pending timeout — found by the
  failover demo (846 of 7,000 events failed before, 0 after). Safe because the cluster deduplicates.
- **Resubmission on a new leader** (Phase 2): the pending slab also keeps the encoded command (1 KiB per
  slot). When the cluster client sees a new leader (`onNewLeader`, or a reconnect), it tells the UdpAgent,
  which resubmits every pending command at once instead of waiting for the NAS to retransmit. Together with
  a 1.5 s leader heartbeat timeout and 0.5 s election timeout, a crashed leader is replaced before a typical
  3 s NAS timeout, so the NAS never notices.
- **Cluster client** keeps polling egress while back-pressured, reconnects asynchronously after a lost
  session, sends keep-alives. Full rings or tables mean "drop", never "block".
- Known JDK limitation: `DatagramChannel.receive` allocates a sender address when the sender changes (~80
  bytes, ~1.3 MB/s at peak with 1,000 NAS); radiusward's own code allocates nothing (`ServerAllocationIT`).

## A session the cluster closed without telling (2026-12-17)
A leader that restarts and is elected again before the other members notice (a restart within the heartbeat
timeout) starts its term by closing the client sessions as timed out. The RADIUS server's ingress to that member's
address simply reconnects to the new process, so nothing tells it: Aeron's client gave up on the closed session only
after about 30 s, every command unanswered meanwhile. Every command a RADIUS server sends is answered, so the cluster
client now drops the session and connects again when commands wait `server.cluster.answer.timeout` (5 s, above a
failover) without a word from the cluster — no reply, no new leader — counted as `cluster_unanswered`; the waiting
requests are submitted again as after a new leader. `LeaderRestartIT` covers it (answered within 15 s; 30 s before).

## A limit for the response cache (2026-12-28)
The cache was limited by time alone (30 s). Offered 32,000 requests/s, a RADIUS server of the small profile reached
about 680,000 entries, where the next doubling of its maps no longer fitted the 128 MiB heap: it stopped with
`OutOfMemoryError`, as in the weekly benchmark's overload steps. Now it keeps at most `server.response.cache.entries`
answers (small: 262,144, which is 30 s at 8,700 requests/s per RADIUS server, 8 s at 32,000) and forgets the oldest
first. Nothing is dropped for it: a retransmission of a forgotten answer is submitted again and answered as a duplicate
by the cluster. Pending requests are never forgotten; they are limited by the pending table and leave the cache with
their slot. Each request is now in one map and once in the ring, not in two maps and twice in the ring: a full cache of
the small profile takes 12 MiB.

## Consequences
- Failover with `kill -9` of the leader under load: every event acknowledged within the NAS retry window
  (Phase 1: ~6 s outage with a 3 s leader heartbeat timeout).
- Phase 2, same test at ~2k requests/s: **0 retransmissions**, worst ACK latency 2.2–2.3 s (detection 1.5 s,
  election ~0.6 s, redirect ~0.1 s), each RADIUS server resubmitting ~2,200 pending commands — locally, in the e2e
  test and in containers (`FailoverTimingIT`, `PartitionIT`).
- Memory: 1.25 KiB per pending slot for the stored command and Proxy-State attributes, allocated in chunks of 256
  slots the first time a slot of a chunk is used (2026-12-07). Free slots are reused lowest first, so a server with a
  few hundred requests in flight keeps a few hundred KiB; the full capacity (small: 20 MiB) is reached only by a
  pile-up such as a leader election, and then kept.
- Late commits for released slots are counted and ignored.
