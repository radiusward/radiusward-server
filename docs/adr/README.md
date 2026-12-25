# Architecture decision records

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-aeron-cluster.md) | Aeron Cluster for replication and consensus | Accepted |
| [0002](0002-ack-boundary.md) | Accounting-Response only after majority commit with fsync | Accepted |
| [0003](0003-event-key-and-dedup.md) | Logical event key and per-session deduplication | Accepted |
| [0004](0004-memory-budget.md) | 1 GiB default memory profile | Accepted |
| [0005](0005-log-determinism-versioning.md) | Deterministic replay across versions | Accepted |
| [0006](0006-nio-udp-transport.md) | Plain NIO `DatagramChannel`, no Netty | Accepted |
| [0007](0007-sink-spi-lag-policy.md) | Pluggable sinks, log-tailing exporter, lag policy | Accepted |
| [0008](0008-dictionaries-licensing-codegen.md) | Bundled CC BY 4.0 FreeRADIUS dictionaries + code generation | Accepted |
| [0009](0009-local-first-development.md) | Local-first development, no Docker in Phase 0–1 | Accepted |
| [0010](0010-configuration.md) | Properties files with environment overrides | Accepted |
| [0011](0011-gateway-pipeline.md) | RADIUS server pipeline: ring buffers, stateless response cache, resubmission | Accepted |
| [0012](0012-session-store-dedup.md) | SessionStore layout and dedup rules | Accepted |
| [0013](0013-operational-endpoints-logging.md) | Management endpoints; non-blocking Log4j2 async logging | Accepted |
| [0014](0014-log-purge.md) | Log purge (spike result, Phase 3) | Accepted |
| [0015](0015-container-image.md) | Container image and runtime layout | Accepted |
| [0016](0016-fault-injection-tests.md) | Fault injection and durability tests in Linux containers | Accepted |
| [0017](0017-exporter.md) | Exporter inside the member: lease, commit-position bound, state-machine reducer | Accepted |
| [0018](0018-storage-model.md) | Storage model: session-first, opt-in history, stable identities, portable primitives | Accepted |
| [0019](0019-nas-device-identity.md) | Devices behind one NAS entry (NAT): device identity in keys and Accounting-On scope | Accepted |
| [0020](0020-authentication-path.md) | The Access-Request path on the server: non-blocking socket agent, bounded workers, reply cache | Accepted |
| [0021](0021-identity-stores.md) | Identity stores: plug-in SPI in the RADIUS server, ordered stores, outage means no answer, credential formats | Accepted |
| [0022](0022-reply-attributes.md) | Reply attributes as data, vendor filter per NAS entry, large replies in the reply cache | Accepted |
| [0023](0023-simultaneous-use.md) | Simultaneous use through the cluster: distinct devices per user, reservations committed before the Accept, state version 6 | Accepted |
| [0024](0024-ms-chap-and-status-server.md) | MS-CHAPv1/v2 from NT hashes, MPPE keys, generic errors; Status-Server on both ports | Accepted |
| [0025](0025-credential-verifiers-and-ldap.md) | Credential verifiers, the LDAP store, pure-Java Netlogon for Active Directory | Accepted |
| [0026](0026-eap-framework.md) | EAP conversations: single-use State tokens, bounded node-local table, method interface, EAP-MD5 | Accepted |
| [0027](0027-java-25-baseline.md) | Java 25 baseline, for the TLS keying-material exporter | Accepted |
| [0028](0028-eap-tls.md) | EAP-TLS: JDK TLS engine, RFC 5216 framing, keys from the exporter, certificate-only users | Accepted |
| [0029](0029-peap.md) | PEAPv0/EAP-MSCHAPv2: shared TLS base, the inner user is authorized, outages keep the conversation | Accepted |
| [0030](0030-ttls.md) | EAP-TTLS with inner PAP and MS-CHAPv2, implicit challenge | Accepted |
| [0031](0031-peap-inner-methods.md) | PEAP inner methods: EAP-GTC (like PAP) and EAP-TLS, chosen by Nak | Accepted |
| [0032](0032-peap-crypto-binding.md) | PEAP crypto-binding (optional by default), `eapol_test` interop for every TLS method | Accepted |
| [0033](0033-client-certificates.md) | Client certificates: identity must match (or names the user), CRL/OCSP revocation, reload on change | Accepted |
| [0034](0034-radsec.md) | RadSec (RFC 6614): TLS over TCP on `SSLEngine` (no Netty), NAS by address and certificate, same decision paths through rings | Accepted |
| [0035](0035-eap-session-resumption.md) | EAP session resumption per RADIUS server, PEAP/TTLS fast reconnect with the inner user authorized again | Accepted |
| [0036](0036-coa-and-session-identity.md) | CoA/Disconnect; sessions' identifying attributes in the replicated state (version 7), off-heap, 2M sessions still in 1 GiB | Accepted |
| [0037](0037-proxying.md) | Proxying realms to home servers: strictly local or proxied, non-blocking on the auth thread, everything re-encrypted, Status-Server health | Accepted |
| [0038](0038-dtls.md) | RADIUS over DTLS 1.2 (RFC 7360) in the RadSec agent: associations per NAS address, retransmission, one packet per record | Accepted |
| [0039](0039-peap-alignment.md) | PEAPv0 only (PEAPv1 not planned), version bits checked, PEAP client certificates, EAP compared with an external server | Accepted |
| [0040](0040-ttls-inner-methods.md) | TTLS with CHAP, MS-CHAPv1 and EAP inside (MS-CHAPv2, GTC, MD5); challenges from the tunnel, MS-CHAPv1 exported at its own length | Accepted |
| [0041](0041-teap.md) | TEAP (RFC 7170/9930): inner EAP or Basic-Password-Auth, Crypto-Binding as wpa_supplicant/hostapd, machine and user chaining | Accepted |
| [0042](0042-eap-pwd.md) | EAP-pwd (RFC 5931), group 19, cleartext or NT-hash preparation, own P-256 arithmetic | Accepted |
| [0043](0043-coa-relay.md) | CoA and Disconnect from home servers relayed to the NAS of the user's session, answered with their Proxy-State; only for users of realms proxied to that home server | Accepted |
| [0044](0044-inner-tunnel-proxying.md) | Tunnels end here, the inner user of a proxied realm is checked by its home server (PAP, CHAP, MS-CHAPv2 with its keys) | Accepted |
| [0045](0045-radius-over-tcp.md) | RADIUS over plain TCP (RFC 6613) in the RadSec agent: NAS by address, its own secret, ports keep their kind | Accepted |
| [0046](0046-dynamic-clients.md) | NAS entries looked up on demand in SQL (`nas` table), off the packet path, copy-on-write table, lifetimes | Accepted |
| [0047](0047-ipv6-nas.md) | IPv6 NAS entries and ranges, longest prefix first, CoA by NAS-IPv6-Address | Accepted |
| [0048](0048-password-formats.md) | yescrypt (ported reference), MD5-crypt, MD5/SMD5, unsalted SHA/SHA-2, LM: for migrations | Accepted |
| [0049](0049-time-and-usage-limits.md) | Login-Time windows, usage counters over the exported sessions, Session-Timeout cut to the earliest end | Accepted |
| [0050](0050-ip-pools.md) | IPv4 pools in PostgreSQL, free after the lease and the exported Stop, sticky per device | Accepted |
| [0051](0051-rules.md) | A small rule layer on Access-Accepts: request conditions, groups, reply changes, reject | Accepted |
| [0052](0052-request-traces.md) | Per-request traces by user, NAS or station, configured or from the management API, secrets hidden | Accepted |
| [0053](0053-totp.md) | TOTP second factor for PAP: Access-Challenge or appended code, codes used once | Accepted |
| [0054](0054-config-reload.md) | SIGHUP and `POST /reload`: NAS entries, stores, counters, pools, TOTP, rules swapped after validation | Accepted |
| [0055](0055-proxy-transports-and-rewriting.md) | Home servers over TCP and DTLS, pre-/post-proxy rewriting per realm, inner proxying over RadSec and TCP | Accepted |
| [0056](0056-chargeable-user-identity.md) | Chargeable-User-Identity: HMAC pseudonym per user and operator, on request or always | Accepted |
| [0057](0057-reject-delay.md) | Access-Rejects held back in the auth agent (1 s), no worker blocked, nothing allocated | Accepted |
| [0058](0058-authentication-log.md) | Authentication log: every accept and reject with its cause, to daily JSON lines and/or PostgreSQL | Accepted |
| [0059](0059-ipv6-pools.md) | IPv6 prefix pools (delegated, framed prefix or address), entries held while their device is online | Accepted |
| [0060](0060-expire-after.md) | Expire-After: accounts end a set time after their first exported session | Accepted |
| [0061](0061-eap-sim-aka.md) | EAP-SIM, EAP-AKA, EAP-AKA′ with local SIM keys: Milenage, SQN in the cluster, encrypted pseudonyms | Accepted |
| [0062](0062-members-and-gateways-on-kubernetes.md) | Members and RADIUS servers on Kubernetes: DNS names, 1.5 s heartbeat, caught-up readiness, a Service per RADIUS server (spike results) | Accepted |
| [0063](0063-seeding-a-replaced-member.md) | A member with an empty volume is seeded from the others with Aeron ClusterBackup before it starts | Accepted |
| [0064](0064-test-reports.md) | Published test reports: Allure 3 per suite with history on GitHub Pages, README badges | Accepted |
| [0065](0065-cluster-backup.md) | A continuous backup outside the cluster (Aeron ClusterBackup) and restore after a lost quorum (`cluster-restore`, automatic with `cluster.restore.from`) | Accepted |
| [0066](0066-benchmarks.md) | Benchmarks with one harness everywhere: ladders to the ceiling, failover at load, JMH; weekly on GitHub, AWS for the ceiling | Accepted |
| [0067](0067-the-radius-server.md) | The NAS-facing process is the RADIUS server (it was called the gateway): `radiusward server`, `server.*`, `radiusward_server_*` | Accepted |
| [0068](0068-embedded-radiusward-and-maven-central.md) | An embedded radiusward (one member, one RADIUS server) for development and tests, published on Maven Central under `io.radiusward` | Accepted |
| [0069](0069-kafka-sink.md) | A Kafka sink: one Kafka transaction per batch with its checkpoint, fenced by `transactional.id` and epoch, topics keyed by session | Accepted |
| [0070](0070-tacacs-plus.md) | TACACS+ for device administration: an agent in the RADIUS server, TLS 1.3 (RFC 9887), command authorization, accounting through the cluster | Accepted |
| [0071](0071-exporter-allocation.md) | Exporter allocation: the PostgreSQL sink writes its COPY data as bytes straight from the attributes (X2), the attribute JSON and export records as bytes for PostgreSQL, File and Kafka (X4); decode-once (X1) and attribute views instead of copies (X3) measured and dropped | Accepted |
| [0072](0072-bounded-sweep.md) | Bounded sweep: at most 10,000 idle sessions closed per sweep, the next one 100 ms later (state version 9; chosen by session key, the same on every member, from state version 11), and exporter batches bounded by their rows plus one log entry | Accepted |
| [0073](0073-http-identity-store.md) | An HTTP identity store and credential verifier: a fixed JSON contract with every request attribute (canonical JSON version 2, vendor-specific and unknown ones included), reply items for any attribute, bounded waiting, HTTPS by default | Accepted |
| [0074](0074-virtual-servers.md) | Virtual RADIUS servers split by ports: own NAS clients, secrets, stores, EAP and certificates, state keyed by virtual server; from the file or a configuration database written through an API; port state as written rows; listeners, pools, certificates and entries changed by a reload | Accepted |
| [0075](0075-nas-entries-in-the-configuration-database.md) | NAS entries in the configuration database: every `nas.<name>.*` option as a row, secrets sealed apart and bound to their entry, applied as a reload on every transport, written through `/nas-clients` | Accepted |
| [0076](0076-certificates-in-the-configuration-database.md) | Certificates in the configuration database: server certificates with sealed keys and CAs, checked before stored, named by `db:<name>` in TLS settings, loaded as files, written through `/certificates` | Accepted |
| [0077](0077-devices-behind-a-nas-entry.md) | The devices behind a NAS entry: listed by the MAC in Called-Station-Id per server, verified requests only, a bounded lock-free table per entry, kept in the configuration database, `GET /nas-clients/{name}/devices` with the secret each sends during a rotation; devices registered or blocked, and unknown ones refused on request | Accepted |
| [0078](0078-proxy-settings-reloaded.md) | Proxy settings reloaded: changed proxies built before the commit, replaced at once, the old ones polled until their requests in flight are done; unchanged ones kept with their connections; the CoA relay's listener still restart-only | Accepted |
| [0079](0079-operating-proxies-and-pools.md) | Operating proxies and pools: drain and resume a home server (kept in the configuration database), release a held lease, refuse unknown realms before the stores, a smaller pool range never hands out the addresses taken out | Accepted |
| [0080](0080-what-each-server-loaded.md) | What each server loaded: its TACACS+ rules file (count, SHA-256, when, the last refused change and why) and its NAS entries (a checksum without secrets), reported to the configuration database and compared by `GET /loaded` | Accepted |
| [0081](0081-tacacs-rules-read-and-checked.md) | TACACS+ rules read and checked through the API: `GET /tacacs/rules` as written with lines, the NAS entries nobody may log in to; `POST /tacacs/check` with the groups from the stores; the file stays their source | Accepted |
| [0082](0082-closing-a-session-its-nas-no-longer-has.md) | Closing a session its NAS no longer has: `SessionClose` in the log, closed as the idle timeout would (state version 13), exported with `close_cause` operator; `POST /coa/close?session-key=` |
| [0083](0083-users-of-an-sql-store-through-the-api.md) | Users of an SQL store changed through the API: `auth.store.<name>.writable`, the FreeRADIUS tables plus `radiusward_user`, NT-Password or bcrypt written by the server, versions with `If-Match`, `/users` on the management port | Accepted |

Format: context, decision, consequences. A superseded ADR stays and links to its replacement.
