# radiusward-server

The RADIUS server is the process that faces the NAS devices. It takes accounting over UDP and hands it to the cluster,
answering only after the commit; it decides Access-Requests from identity stores, with EAP; and it speaks RadSec, DTLS
and plain TCP, proxies realms to home servers and sends CoA and Disconnect-Requests. It is also the TACACS+ server
for device administration: logins, command authorization and accounting committed by the cluster. The replicated
state lives in the cluster. `radiusward-server` is what `radiusward.jar server` and the container image run, and what
`radiusward-embedded` starts inside a JVM.

**Stability:** Internal: published as a dependency of `radiusward-embedded` and the distribution (`radiusward.jar`); it may change in any release.

## Use it

You normally do not depend on it directly: operators run it with `radiusward.jar server` or the image, and developers
get it through [`radiusward-embedded`](../embedded/README.md). To add identity stores or credential verifiers, write a
plug-in against [`radiusward-auth-api`](../auth-api/README.md) instead.

```bash
java -jar distribution/target/radiusward.jar server --config config/local/server-a.properties --config config/local/nas-clients.properties
```

## What's inside

| Area | What it does |
|---|---|
| Wiring | `RadiusServer`, `ServerAssembly`, `ServerMain`: dictionary, embedded media driver, rings, agents and threads; SIGHUP reload, drain on SIGTERM |
| Accounting | `UdpAgent` and `ClusterClientAgent`: validate, deduplicate, extract, submit to the cluster, answer after the commit ([ADR 0006](../docs/adr/0006-nio-udp-transport.md), [ADR 0011](../docs/adr/0011-gateway-pipeline.md)) |
| NAS entries | `NasRegistry`, `DynamicClients`: NAS by source address, secret and Message-Authenticator policy, optionally looked up in SQL |
| Virtual servers | `VirtualServers`, `ServerReload`, `ConfigDatabase`, `VirtualServersApi`: several RADIUS and TACACS+ services on ports of their own, each with its NAS entries, from the file or a configuration database, changed by a reload ([ADR 0074](../docs/adr/0074-virtual-servers.md)) |
| Authentication | `AuthAgent`, `AccessWorker`, `AuthStores`: Access-Requests decided on worker threads from identity stores and credential verifiers ([ADR 0020](../docs/adr/0020-authentication-path.md)) |
| EAP | `EapAuthenticator`: MD5, TLS, PEAP, TTLS, TEAP, pwd, SIM, AKA and AKA′ ([ADR 0026](../docs/adr/0026-eap-framework.md)) |
| RadSec, DTLS, TCP | `RadsecAgent`, `DtlsServer`: RADIUS over TLS, DTLS 1.2 and plain TCP ([ADR 0034](../docs/adr/0034-radsec.md)) |
| TACACS+ | `TacacsAgent`, `TacacsLogins`, `TacacsAccounting`: TACACS+ over TLS 1.3 and plain TCP for device administration: logins through the authentication workers, command authorization by a rules file, accounting answered after the commit ([ADR 0070](../docs/adr/0070-tacacs-plus.md), [docs/tacacs.md](../docs/tacacs.md)) |
| Proxying | `Proxy`, `HomeServers`, `RealmDiscovery`: realms sent to home servers, with failover ([ADR 0037](../docs/adr/0037-proxying.md)) |
| CoA and Disconnect | `DynamicAuthorization`, `CoaService`, `CoaApi`: RFC 5176 requests to the NAS, through an HTTP API ([ADR 0036](../docs/adr/0036-coa-and-session-identity.md)) |

It never blocks and never allocates per packet (`ServerAllocationIT`, 100k accounting packets over UDP and over TCP,
100k Access-Requests, and TACACS+ packets, logins, authorizations and accounting records). A retransmit of a request
pending for over 1 s (`server.retransmit.resubmit.after`) is resubmitted, so commands lost with a failed leader are
recovered.

### Classes

| Class | Role |
|---|---|
| **Wiring** | |
| `RadiusServer`, `ServerAssembly`, `ServerConfig`, `ServerMain`, `ServerStats` | the RADIUS server and how it is put together: dictionary, embedded media driver, rings, agents and threads, management; `server.*`; the `radiusward server` entry point (SIGHUP reload, drain on SIGTERM); counters |
| `AuthPlugins` | identity stores and credential verifiers given in code to a server started in code (an embedded one, a test), besides the plug-ins on the class path and in `auth.plugins.dir` |
| **Virtual servers** | |
| `VirtualServers`, `VirtualServerDirectory`, `VirtualServerAuth`, `VirtualServerProxy`, `VirtualServerHandlers`, `VirtualServerStats` | `default` and the ones of `virtual-server.<name>.*` ([ADR 0074](../docs/adr/0074-virtual-servers.md)): the port a request arrives on decides which answers it; who each index is, for agents, workers and CoA; a virtual server's own `auth.*` and proxy settings or `default`'s, never a mix; a handler per virtual server; requests counted per virtual server |
| `VirtualServerSockets`, `Listeners`, `PortPlan`, `PortKind`, `ConnectionPool`, `VirtualServerTls`, `StreamAgentCore` | the UDP sockets and stream listeners of every virtual server; what a reload does to a port (opened, closed, moved with the old one draining, a failed one tried again); a connection pool per virtual server and transport; certificates of virtual servers with their own; what `RadsecAgent` and `TacacsAgent` share of this |
| `StreamClients`, `TacacsDevices`, `StableIndexes`, `ReloadCloses` | the NAS entries reached over RadSec, DTLS and TCP and the TACACS+ devices, by an index that a reload keeps and never gives to another entry; which connections a reload closes: those bound before its table |
| `ServerReload`, `ReloadPart`, `ReloadSummary`, `RestartOnly`, `Rollback` | a reload in two steps, check and commit, a failure leaving everything as it was; what each stream agent takes from it; what it changed, for the log and `POST /reload`; settings only a restart changes, refused by a reload; what a start or reload opened, closed again on failure |
| `ConfigDatabase`, `ConfigJdbc`, `ConfigStore`, `ConfigSource`, `ConfigRow`, `ConfigRowProperties`, `ConfigWrites`, `ConfigDatabaseSchema`, `SecretSeal`, `PortStateRow` | virtual servers from PostgreSQL (`radiusward_config.virtual_server`), read every `config.sql.poll` and applied as a reload; writes through the API with `If-Match`; catch-all secrets sealed with AES-256-GCM under `config.secrets.key-file`; each server's ports in `server_port_state`; the SQL for a DBA |
| `VirtualServersApi`, `ApiTokens`, `JsonBody`, `ServerState` | `/virtual-servers` on the management port; an API's own token and each virtual server's, compared in constant time; strict JSON request bodies; `/health`, `/ready`, `/state`, `/metrics` |
| **Accounting** | |
| `UdpAgent`, `UdpReceiver` | owns the accounting socket: validate, NAS lookup, authenticators, response cache, extract, event keys, submit; builds and sends the response after commit; the socket read in batches, shared with RadSec's requests |
| `ClusterClientAgent` | owns the Aeron Cluster client: `tryClaim` into the cluster, polls egress while back-pressured, reconnects |
| `RequestVerifier` | a request's Request Authenticator and Message-Authenticator as its NAS entry's policy asks, for both agents and Status-Server; a verdict without I/O or allocation |
| `NasRegistry`, `NasClient`, `NasConfig`, `DeviceIdentity` | configured NAS by source address (IPv4 exact, allocation-free; CIDR; IPv6), secret, Message-Authenticator policy; the device behind an entry ([ADR 0019](../docs/adr/0019-nas-device-identity.md)) |
| `EventKeys`, `Murmur3`, `UserKeys` | session key and exact key (pinned layout, one for every vendor); user and device keys shared with simultaneous use |
| `ResponseCache`, `PendingTable` | RFC 5080 duplicate detection, state only (PENDING with correlation id / COMMITTED); preallocated in-flight requests |
| `DynamicClients` | NAS entries looked up on demand in SQL for unknown addresses, off the packet path, copy-on-write table ([ADR 0046](../docs/adr/0046-dynamic-clients.md)) |
| **Authentication** | |
| `AuthAgent` | Access-Requests ([ADR 0020](../docs/adr/0020-authentication-path.md)): its own non-blocking socket; validate, NAS lookup, Message-Authenticator (required by default), reply cache, hand-off to the workers, send the replies; delayed rejects ([ADR 0057](../docs/adr/0057-reject-delay.md)) |
| `AccessWorker`, `AccessSlots`, `AccessHandler`, `AccessContext`, `SlotWorker` | bounded hand-off to worker threads that decide a request (`AccessHandler`) and build the signed reply; `SlotWorker` is the poll–decide–hand-back loop over a slot table that `AccessWorker` and `TacacsAuthorizer` share |
| `ReplyCache`, `AuthConfig`, `AuthStats`, `AuthMetrics`, `StoreLookups`, `EnumCounters` | RFC 5080 reply cache with in-flight marks; `server.auth.*`; counters, store look-ups and EAP outcomes for `/metrics`; `EnumCounters` holds every counter by enum value, labelled once |
| `StoreAccessHandler`, `AuthRequest`, `AccessPolicies` | the store handler: one request's state on a worker, and the settings it takes once per request so a reload never mixes them |
| `AuthStores`, `UserDirectory`, `CheckItems`, `ValueComparison` | identity stores from `auth.*` ([ADR 0021](../docs/adr/0021-identity-stores.md)); the user found and authorized: stores in order, check items, groups |
| `PasswordChecks`, `PasswordCheck`, `ShaCrypt`, `BCrypt`, `Yescrypt`, `Md5Crypt`, `TotpFactor`, `Totp` | the credential against the stores or a verifier ([ADR 0025](../docs/adr/0025-credential-verifiers-and-ldap.md)); stored formats: cleartext, SHA-crypt, bcrypt, yescrypt, MD5-crypt, salted SHA, PBKDF2, legacy digests ([ADR 0048](../docs/adr/0048-password-formats.md)); TOTP as a second factor ([ADR 0053](../docs/adr/0053-totp.md)) |
| `MsChapAuthenticator` (`MsChap` in [`eap`](../eap/README.md)) | MS-CHAPv1/v2 verification, authenticator response, MPPE keys and their RFC 2548 encryption ([ADR 0024](../docs/adr/0024-ms-chap-and-status-server.md)) |
| `Admission`, `Restrictions`, `SessionLimits`, `ClusterReservations` | after the credential: Expiration, Expire-After, Login-Time, usage counters, Simultaneous-Use through the cluster with a mailbox per worker ([ADR 0023](../docs/adr/0023-simultaneous-use.md), [0049](../docs/adr/0049-time-and-usage-limits.md)) |
| `ReplyEncoder`, `AddressAssignment`, `IpPools`, `LoginTime`, `UsageCounters` | reply items merged and filtered by the NAS entry's vendors ([ADR 0022](../docs/adr/0022-reply-attributes.md)); IPv4 and IPv6 pools in PostgreSQL ([ADR 0050](../docs/adr/0050-ip-pools.md), [0059](../docs/adr/0059-ipv6-pools.md)); Login-Time windows; usage counters over the exported sessions |
| `Rules`, `RulesFile` | the rule layer on Access-Accepts, parsed into typed conditions and actions ([ADR 0051](../docs/adr/0051-rules.md)) |
| `Cui`, `AuthLog`, `Tracer`, `ReloadApi`, `HttpJson`, `OnceLogger` | Chargeable-User-Identity ([ADR 0056](../docs/adr/0056-chargeable-user-identity.md)); the authentication log ([ADR 0058](../docs/adr/0058-authentication-log.md)); per-request traces with secrets hidden ([ADR 0052](../docs/adr/0052-request-traces.md)); reload on SIGHUP or `POST /reload` ([ADR 0054](../docs/adr/0054-config-reload.md)); what the HTTP APIs share; warnings logged once |
| **EAP** | |
| `EapAuthenticator`, `EapConversations`, `EapMethod`, `EapMd5`, `EapConfig` | EAP in RADIUS: packets over `EAP-Message`, conversations by single-use State, methods ([ADR 0026](../docs/adr/0026-eap-framework.md)) |
| `TlsTunnel`, `SslEngines`, `EapTls`, `EapTlsConfig`, `TlsCredentials`, `CertificateIdentity` | the JDK TLS engine in RFC 5216 framing with exporter keys; EAP-TLS ([ADR 0028](../docs/adr/0028-eap-tls.md)); the server's certificate, key, client CAs and CRL/OCSP revocation, reloaded when the files change; the identity checked against the certificate ([ADR 0033](../docs/adr/0033-client-certificates.md)) |
| `Peap`, `Ttls`, `Teap`, `InnerEap`, `InnerCredentials` | PEAPv0 with inner MSCHAPv2, GTC or TLS and crypto-binding ([ADR 0029](../docs/adr/0029-peap.md), [0032](../docs/adr/0032-peap-crypto-binding.md)); TTLS with inner PAP, CHAP, MS-CHAP and EAP ([ADR 0030](../docs/adr/0030-ttls.md), [0040](../docs/adr/0040-ttls-inner-methods.md)); TEAP ([ADR 0041](../docs/adr/0041-teap.md)); inner credentials checked like outer ones, waiting while a store is down |
| `EapPwd` | EAP-pwd with group 19 ([ADR 0042](../docs/adr/0042-eap-pwd.md)) |
| `EapSim`, `EapAka`, `SimIdentities`, `SimSubscriber`, `SimConfig` | EAP-SIM, EAP-AKA and EAP-AKA′ with MILENAGE, sequence numbers from the cluster, pseudonyms and fast re-authentication ([ADR 0061](../docs/adr/0061-eap-sim-aka.md)) |
| **RadSec, DTLS, TCP** | |
| `RadsecAgent`, `StreamConnection`, `StreamPeer`, `DtlsServer`, `PeerSlots`, `EngineLoop`, `RadsecPeers`, `RadsecLink`, `RadsecConfig`, `HandshakeTasks` | RadSec: TLS over TCP with `SSLEngine`, NAS by address and certificate, packets to the auth and accounting agents and replies back through rings by connection and generation, the socket, TLS records, handshake tasks and output of a stream connection, RADIUS or TACACS+, in `StreamPeer`, the slots and generations of either transport in `PeerSlots`, the `SSLEngine` loops of these and of the TLS and DTLS home server clients once in `EngineLoop` ([ADR 0034](../docs/adr/0034-radsec.md)); RADIUS over DTLS 1.2 on the same agent ([ADR 0038](../docs/adr/0038-dtls.md)); RADIUS over plain TCP ([ADR 0045](../docs/adr/0045-radius-over-tcp.md)); certificate checks and OCSP of TLS and DTLS handshakes on a small pool of their own (`HandshakeTasks`), a full pool refusing the handshake ([ADR 0033](../docs/adr/0033-client-certificates.md)) |
| **TACACS+** | |
| `TacacsAgent`, `TacacsDispatcher`, `TacacsConnection`, `TacacsConfig` | TACACS+ ([ADR 0070](../docs/adr/0070-tacacs-plus.md)): TLS 1.3 and plain listeners on one thread, devices bound by certificate or address and key through `RadsecPeers.bind`, each packet checked whole with `radiusward-tacacs-codec`, single-connection mode, limits in total and per device |
| `TacacsRules`, `TacacsRulesFile`, `TacacsAuthorizations`, `TacacsAuthorizer` | TACACS+ command authorization: the rules file (device groups, command sets, rules; first match, deny by default) read again when it changes, and the slots through which the agent hands requests to workers of their own that look up the user's groups in the identity stores and decide |
| `TacacsLogins`, `TacacsSessions`, `TacacsAccessRequests`, `TacacsLink`, `TacacsVersionWarnings` | TACACS+ authentication (`TacacsLogins`): the START checked, ASCII prompts and CONTINUEs, a login with the wrong header minor version refused with ERROR and logged at most once a minute per device; the sessions of a connection (prompts, sequence numbers, timeouts), each login written as a signed Access-Request (PAP, CHAP, MS-CHAPv1/v2, ASCII, `enable` as `$enab<level>$`) and decided by the `AuthAgent`'s workers through a ring, its answer routed back by connection, session and their generations |
| `TacacsAccounting`, `TacacsAccountingPending`, `TacacsClusterLink` | TACACS+ accounting: each record to the cluster as a `TacacsAccounting` command and answered SUCCESS only after its commit, as for RADIUS; kept until then and sent again after a new leader; without a cluster ERROR |
| **Proxying** | |
| `Proxy`, `ProxyCodec`, `ProxyConfig`, `SaltedValues`, `HomeServers`, `HomeState` | proxying realms to home servers on the auth thread: the rewritten request and answer with re-encryption and Proxy-State, home server pools, health and failover ([ADR 0037](../docs/adr/0037-proxying.md)) |
| `HomeConnection`, `TlsClient`, `HomeTcpClient`, `HomeDtlsClient`, `ProxyRewrite`, `InnerProxy` | home servers over TLS, TCP and DTLS beside UDP, per-realm pre-/post-proxy rewriting, inner credentials to a home server ([ADR 0044](../docs/adr/0044-inner-tunnel-proxying.md), [0055](../docs/adr/0055-proxy-transports-and-rewriting.md)) |
| `RealmDiscovery`, `DiscoveredRealms` | home servers of realms found in DNS (NAPTR, SRV), off the proxy's thread (RFC 7585) |
| **CoA and Disconnect** | |
| `DynamicAuthorization`, `CoaService`, `CoaApi`, `CoaConfig`, `ClusterQueries`, `DisconnectOldest`, `StoreSweep`, `CoaRelay` | CoA and Disconnect-Requests (RFC 5176): sessions found in the replicated state, requests over UDP, RadSec or DTLS, ACK/NAK and retries, the token-protected HTTP API, Simultaneous-Use disconnecting the oldest session, the store sweep ([ADR 0036](../docs/adr/0036-coa-and-session-identity.md)); relayed from home servers ([ADR 0043](../docs/adr/0043-coa-relay.md)) |

## Configuration

Properties files and `RADIUSWARD_*` environment variables; every key is in
[configuration.md](../docs/configuration.md#radius-server). A RADIUS server that answers accounting and
Access-Requests from a users file:

```properties
profile=small
server.id=1
server.listen.host=127.0.0.1
server.listen.port=1813
server.egress.host=localhost
cluster.members=localhost,localhost,localhost
cluster.base.port=9000
management.http.port=9190

server.auth.enabled=true
server.auth.port=1812
auth.stores=local
auth.store.local.type=file
auth.store.local.path=/etc/radiusward/users

nas.local.address=127.0.0.1
nas.local.secret=${env:NAS_SECRET}
nas.local.message-authenticator=optional
```

| Keys | Section of configuration.md |
|---|---|
| `server.*`, `dictionary.dir` | [RADIUS server](../docs/configuration.md#radius-server) |
| `nas.<name>.*`, `nas.dynamic.*` | [NAS clients](../docs/configuration.md#nas-clients-server), [NAS entries from a database](../docs/configuration.md#nas-entries-from-a-database-server) |
| `auth.*`, `trace.*`, `reload.api.token` | [Identity stores](../docs/configuration.md#identity-stores) |
| `radsec.*` | [RadSec](../docs/configuration.md#radsec-server) |
| `tacacs.*` | [TACACS+](../docs/configuration.md#tacacs-server) |
| `proxy.enabled`, `realm.<id>.*`, `pool.<id>.*`, `home.<id>.*` | [Proxying](../docs/configuration.md#proxying-server) |
| `coa.*` | [CoA and Disconnect](../docs/configuration.md#coa-and-disconnect-server) |
| `virtual-server.<name>.*`, `config.api.token` | [Virtual servers](../docs/configuration.md#virtual-servers-server) |
| `config.sql.*`, `config.secrets.key-file` | [Virtual servers from the configuration database](../docs/configuration.md#virtual-servers-from-the-configuration-database-server) |

NAS entries, identity stores, counters, pools, TOTP, CUI, the reject delay, rules, the TACACS+ rules and trace conditions, and
the virtual servers with their ports, connection pools, certificates, the NAS entries reached over RadSec, DTLS and TCP and
the TACACS+ devices reload on SIGHUP or `POST /reload` ([ADR 0054](../docs/adr/0054-config-reload.md)); `default`'s listeners
and pools, which transports run and each virtual server's proxy settings need a restart, and a reload that changes them is
refused.

## Requirements

- Java 25 (EAP key material uses the TLS exporter API of Java 25, [ADR 0027](../docs/adr/0027-java-25-baseline.md)).
- `--add-exports java.base/jdk.internal.misc=ALL-UNNAMED` for Agrona and Aeron (`radiusward.jar` sets it in its
  manifest).
- Runtime dependencies: Aeron and Agrona (Apache-2.0), Apache Log4j 2 with the LMAX Disruptor (Apache-2.0), and the
  radiusward modules `protocol`, `common`, `radius-codec`, `tacacs-codec`, the bundled dictionaries, `eap` and
  `auth-api`. JDBC drivers for SQL features go on the class path or in `auth.plugins.dir`.

## Learn more

- [Architecture](../docs/architecture.md) and the [accounting contract](../docs/accounting-contract.md)
- [ADR 0067: the RADIUS server](../docs/adr/0067-the-radius-server.md)
- [Configuration reference](../docs/configuration.md)
- [Local cluster](../docs/operations/local-cluster.md), [Docker](../docs/operations/docker.md),
  [Kubernetes](../docs/operations/kubernetes.md), [bare metal](../docs/operations/bare-metal.md),
  [monitoring](../docs/operations/monitoring.md)
- [`radiusward-embedded`](../embedded/README.md), [`radiusward-auth-api`](../auth-api/README.md),
  [`distribution`](../distribution/README.md)

## License

Apache-2.0.
