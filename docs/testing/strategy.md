# Test strategy

## Pyramid

| Level | Where | Runs | What it proves |
|---|---|---|---|
| Unit | `src/test/java/**/*Test.java` | `./mvnw verify` (Surefire, with JaCoCo) | parser, codec, generator behaviour |
| Property-based fuzzing | `CodecFuzzTest`, `Aaa4jDifferentialTest` (jqwik) | `./mvnw verify` | decoder and Access-Request credential handling never throw or read out of bounds; agreement with aaa4j on random attribute sets and passwords |
| Differential | `Aaa4jDifferentialTest` | `./mvnw verify` | our codec and aaa4j-radius accept each other's packets and authenticators; User-Password encrypted by either decrypts in the other; aaa4j verifies our Access-Accept/Reject/Challenge |
| Standard vectors | `RadiusAuthenticatorTest` | `./mvnw verify` | RFC 2865 §7.1 response authenticator and User-Password, RFC 2104/2202 HMAC-MD5; `AccessRequestsTest`: CHAP against an independent JDK reference |
| Vendor fixtures | `VendorFixtureTest` | `./mvnw verify` | 33 packets (BNG: Cisco, Juniper, Juniper ERX, MikroTik, Huawei; Wi-Fi: Aruba, Meraki, MikroTik hotspot, Open-Mesh, Ruckus, Ubiquiti UniFi × Start/Interim/Stop) encode byte-exactly, verify, extract correctly; aaa4j decodes them too |
| Allocation | `HotPathAllocationIT` (Failsafe, no JaCoCo) | `./mvnw verify` | 1M accounting packets through the receive path allocate < 4 KB in total; so do 1M PAP + CHAP Access-Requests with replies |
| Interop | `FreeRadiusInteropIT`, `FreeRadiusClientInteropIT` | `./mvnw -Pinterop verify` (FreeRADIUS 3.2 from `brew install freeradius-server`; found on the PATH or in Homebrew's directories, skipped if missing) | a real FreeRADIUS accepts our accounting requests and we verify its responses; FreeRADIUS's `radclient` gets correct answers from our RADIUS server for PAP, CHAP, MS-CHAPv1 (MPPE keys, `E=691`) and Status-Server |
| Loopback UDP | `RadClientTest` | `./mvnw verify` | radclient against a codec-based responder: retries, timeouts, Message-Authenticator |
| Protocol | `ProtocolRoundTripTest` | `./mvnw verify` | every SBE message round-trips; a v1 decoder reads v2 |
| State machine | `AccountingStateMachineTest`, `DuplicatesPropertyTest`, `SnapshotAndReplayTest`, `StateMachineAllocationIT` | `./mvnw verify` | dedup rules, duplicates never change results, a Start delayed behind its session's Interim or Stop never changes the session's result, any arrival order of all events ends in the same sessions as in-order delivery, snapshots and replay are deterministic, no allocation |
| RADIUS server component | `UdpAgentTest`, `RequestVerifierTest`, `ServerAllocationIT` | `./mvnw verify` | every Message-Authenticator rule with packets alone; real loopback UDP with the cluster simulated through the rings; no allocation per packet, also with device identities; every vendor fixture keeps its session with the attribute it sends in every packet |
| Cluster client | `ClusterClientAgentTest` | `./mvnw verify` | what the cluster sends back, without a cluster: accounting outcomes and new leaders to the accounting agent, reservation and SQN results to the waiting worker, reports to the waiting CoA query, other schemas ignored, a full ring counted |
| Access-Requests | `AuthAgentTest`, `ReplyCacheTest`, `ServerAuthIT`, `ServerAllocationIT` | `./mvnw verify` | signed Accept/Reject over loopback UDP with Message-Authenticator first; required Message-Authenticator (and with EAP); retransmissions dropped while decided, then answered from the cache; full slots drop; handler errors survive; 8 concurrent clients × 250 requests through 4 workers each get their own reply; no allocation per request |
| Metric names | `MetricsGoldenTest`, `EnumCountersTest` | `./mvnw verify` | the RADIUS server's `/metrics` families, labels and result values, with authentication, RadSec, DTLS, TCP and a proxy, against `metrics-golden.txt` (`-Dmetrics.update=true` writes it anew, for review): a rename fails the build, since dashboards and alert rules know them |
| Stored formats and upgrades | `SnapshotFixtureTest`, `ExportFormatGoldenTest`, `ReleasedMigrationsTest` | `./mvnw verify` | a snapshot each release wrote (`snapshots/<release>.snapshot`) restores to the state it recorded; the canonical attribute JSON of every vendor fixture and the event and session records stay as `export-format.golden` pins them; a released SQL migration keeps its checksum (databases refuse a changed one). Rewrite with `-Dsnapshot.release=<version>`, `-Dgolden.update=true`, `-Dmigrations.update=true`, for review |
| Upgrade from the previous release | `UpgradeFromReleaseIT` (linux-tests) | `-Plinux` (nightly; Docker) | a cluster, RADIUS servers and the PostgreSQL export on the previous release's image, upgraded member by member and server by server to the build under test under load: nothing acknowledged lost from the state or PostgreSQL, the release's events sent again are duplicates, the new state version active |
| Shipped configurations | `ShippedServerConfigTest`, `ShippedNodeConfigTest`, `ShippedConfigTest` | `./mvnw verify` | the Compose configuration (with its RadSec/DTLS, EAP, Kafka and profile variants and its environment) and the local cluster's, read as the processes read them: RADIUS servers parsed as written and started with only ports and addresses moved here, members and the backup with their export, sinks and purge |
| Identity stores | `PasswordCheckTest`, `ShaCryptTest`, `BCryptTest`, `UserDirectoryTest`, `PasswordChecksTest`, `ReplyEncoderTest`, `StoreAccessHandlerTest`, `AuthStoresTest`, `FileStoreTest`, `SqlStoreTest`, `ServerAuthIT` | `./mvnw verify` (`SqlStoreTest` needs Docker) | credential formats against JDK references, the SHA-crypt and bcrypt vectors, and Bouncy Castle (test scope) for bcrypt over random inputs; the bcrypt cost ceiling; PAP/CHAP decisions with check items, groups, reply merge and vendor attributes; store order, outage → no answer, look-up and slow-hash caching; users-file parsing and reload; SQL schema, injection safety, bounded pool, unreachable database; the real RADIUS server answering PAP and CHAP from a users file; reply vendor filter per NAS entry and its counter; reply items checked at load; concurrent workers with their own caches always decide correctly; large replies in the reply cache |
| Simultaneous use | `SimultaneousUseTest`, `SessionStoreTest`, `UserKeysTest`, `ClusterReservationsTest`, `AdmissionTest`, `UdpAgentTest`, `SimultaneousUseIT` | `./mvnw verify` | version gate (ignored before 6, same digest as older code); distinct devices online and reserved; same device let in; expiry and sweep; unknown devices; capacity; Accounting-On and idle timeout free places; snapshot round trip decides alike; keys equal across MAC notations and name case; worker mailbox and timeout; three members and two servers: the limit holds across RADIUS servers and a Stop frees the place |
| MS-CHAP, Status-Server | `MsChapTest`, `MsChapAuthenticatorTest`, `PasswordCheckTest`, `AuthAgentTest`, `UdpAgentTest`, `ServerAuthIT` | `./mvnw verify` | MD4 (RFC 1320), MS-CHAPv2 and authenticator response (RFC 2759 §9.2), MPPE master/send key (RFC 3079 §3.5.3); RFC 2548 key encryption reversed as a NAS does; v1 keys; errors E=691; cleartext only with the opt-in; DOMAIN\\user; NT-Password for PAP; Status-Server answered only with a valid Message-Authenticator, on accounting only while connected, never cached; MS-CHAPv2 through a real RADIUS server |
| LDAP, verifiers, Netlogon | `LdapStoreTest`, `PasswordChecksTest`, `MsChapAuthenticatorTest`, `AuthStoresTest`, `NetlogonCryptoTest`, `SecureChannelIT`, `NetlogonVerifierIT`, `ServerNetlogonIT`, `DomainControllersTest` | `./mvnw verify` (Docker: a Samba AD domain controller from `testing/samba-ad`) | users, groups, nested groups, required groups, policies, attribute mapping, disabled accounts, filter injection; PAP by binding as the user, no empty-password binds; LDAPS with an own CA, plain LDAP refused; failover; verifiers chosen by store or Auth-Type, MS-CHAP from a verifier's session key (RFC 2759 vector), unavailable → no answer; Netlogon: endpoint mapper, AES secure channel, wrong machine password refused, sealed network logons with the expected session key; the verifier for MS-CHAPv1/v2 and PAP, three user-name forms, rejections, 8 threads on 2 channels, unreachable DC and wrong machine password → unavailable; MS-CHAPv2 through a real RADIUS server with the LDAP store (success value and MPPE keys right, group policy applied, a non-member rejected); DNS SRV ordering and refresh; failover past a silent domain controller; a frozen one (container paused): no answers, then a fresh channel. These fault scenarios run as Docker tests in the module, not in `-Plinux`: they need no radiusward image |
| EAP framework | `EapPacketTest`, `EapConversationsTest`, `EapAuthenticatorTest`, `FreeRadiusClientInteropIT` | `./mvnw verify`, `-Pinterop` | EAP over several `EAP-Message` attributes, malformed packets; State single-use, per NAS, expiry, bounded table with sweep; EAP-MD5 conversation to EAP-Success with reply items; EAP-Failure on wrong password, unknown user, used or expired State, Nak to an unoffered method; an answer to another request not answered; EAP-MD5 needs the chap opt-in; `radeapclient` gets Accept and Reject from a real RADIUS server |
| EAP supplicant | `EapSupplicantIT`, `ServerAuthIT`, `SimSupplicantIT` | `./mvnw verify` | the published client (`radiusward-client`) against the RADIUS server: EAP-MD5, EAP-TLS, PEAP with MS-CHAPv2 (crypto-binding answered) and GTC, TTLS with PAP, CHAP, MS-CHAP and MS-CHAPv2, TEAP with Basic-Password-Auth and inner GTC (crypto-binding answered), EAP-pwd, and on a three-member cluster EAP-SIM, EAP-AKA and EAP-AKA′ with a simulated card (the card's SQN, a resynchronisation, a wrong key and an unknown IMSI); accept and reject, reply items, the device's MSK equal to the MS-MPPE keys, a server of another CA refused |
| Plug-ins given in code | `InCodePluginsIT`, `AuthStoresTest`, `PluginLoadingTest` | `./mvnw verify` | an identity store, a credential verifier and a sink given in code instead of found as plug-ins: the RADIUS server answers from them, the member exports to the sink; a type also a plug-in's refused |
| Embedded radiusward | `EmbeddedRadiuswardIT`, `EmbeddedClusterIT`, `EmbeddedEapAndCoaIT`, `FootprintIT`, `BuilderTest`; `testing/embedded-consumer` | `./mvnw verify`; the consumer in CI's e2e job | logins with the builder's users, the developer's store, verifier and sink (closed once), accounting acknowledged after the commit and counted once, the session state, a paused cluster without acknowledgements, instances in parallel; three members losing the leader and the majority, a RADIUS server stopped and back on its ports; PEAP, TTLS, TEAP and EAP-TLS with the throwaway CA, SIM/AKA/AKA′ subscribers; CoA and Disconnect to a NAS; startup time and memory; a project outside the build with only the published jar |
| JUnit extension | `RadiuswardExtensionIT` | `./mvnw verify` | sample test classes run through JUnit's test kit: one server per class or per test, closed after a failure too, the builder in code, a malformed annotation, classes in parallel |
| EAP-TLS | `EapTlsTest`, `ServerAuthIT` | `./mvnw verify` | test certificates from Bouncy Castle (test scope); a JDK TLS client as the peer: TLS 1.3 and 1.2 to EAP-Success, MS-MPPE keys equal to the MSK the client exports itself, fragments of 90–100 bytes both ways, untrusted or missing client certificate → EAP-Failure, certificate-only users, `require.user`, message limit; over UDP through a real RADIUS server with Message-Authenticator and challenges over 1 KiB, a store entry rejecting a certified device |
| PEAP | `EapTlsTest`, `PeapPeer` | `./mvnw verify` | PEAPv0/EAP-MSCHAPv2 with TLS 1.3 and 1.2, anonymous outer identity, the inner user's NT hash or cleartext opt-in, its reply items, the client checking the server's authenticator response, MPPE keys equal to the client's; wrong password (MS-CHAPv2 Failure, then EAP-Failure), unknown and rejected inner users; an inner verifier, and its outage: no answer, then the retransmission continues the conversation |
| TTLS | `EapTlsTest`, `TtlsPeer` | `./mvnw verify` | TTLS/PAP on TLS 1.2 and 1.3 with cleartext and SHA-crypt passwords, reply items and keys; wrong password; TTLS/MS-CHAPv2 with the implicit challenge, server proof checked, a relayed challenge refused; PAP through a verifier and its outage (no answer, the retransmission repeats only the check) |
| PEAP inner methods | `EapTlsTest`, `PeapPeer` | `./mvnw verify` | EAP-GTC chosen by Nak, checked against a SHA-crypt hash and through a PAP-only verifier; a Nak to an unoffered method; EAP-TLS inside PEAP with a certificate-only user, an untrusted inner certificate rejected |
| Tunnels against Active Directory | `TunnelNetlogonIT` (in `verifiers/netlogon`, with the RADIUS server test-jar) | `./mvnw verify` (Docker: Samba AD) | PEAP/MS-CHAPv2 on TLS 1.3 and 1.2, TTLS/MS-CHAPv2 and TTLS/PAP, PEAP/GTC: users from the LDAP store, credentials checked by the Netlogon verifier, the client verifying the server's proof built from the session key the domain controller returned; wrong password, account disabled in the domain |
| `eapol_test` interop | `EapolTestIT` | `./mvnw verify` (Docker: `testing/eapol-test`) | wpa_supplicant 2.10 against the real RADIUS server over UDP: EAP-TLS, PEAP (MS-CHAPv2, GTC, inner EAP-TLS), TTLS (PAP, MS-CHAPv2), each on TLS 1.2 and 1.3 with 400-byte fragments both ways; PEAP with crypto-binding required and off; `eapol_test` compares the MS-MPPE keys with its own MSK; wrong passwords, a disabled user, a certificate of another CA, an identity that is not the certificate's; each run's log in `server/target/eapol-test` |
| TTLS inner methods | `InnerEapTest`, `EapolTestIT#ttlsInnerMethods`, `ExternalEapComparisonIT` | `./mvnw verify` (Docker), `-Pinterop` | CHAP, MS-CHAPv1 and EAP inside TTLS (EAP-MSCHAPv2, EAP-MD5, EAP-GTC) over TLS 1.2 and 1.3 with matching keys, wrong passwords rejected, Naks, an unavailable inner check retried, the same outcomes as an external server |
| TEAP | `TeapKeysTest`, `TeapTest`, `EapolTestIT#teap*`, `ExternalEapComparisonIT` | `./mvnw verify` (Docker), `-Pinterop` | key hierarchy and Compound MAC against wpa_supplicant's logged values; TLV parsing; inner EAP-MSCHAPv2/GTC/MD5 over TLS 1.2 and 1.3, Basic-Password-Auth, machine (EAP-TLS) then user (EAP-MSCHAPv2) chained, wrong passwords; the same outcome as an external server |
| EAP-pwd | `EapPwdTest`, `EapolTestIT#pwd`, `ExternalEapComparisonIT` | `./mvnw verify` (Docker), `-Pinterop` | against a test peer: cleartext and NT-hash preparations, wrong passwords, reflected commits, invalid scalars and elements, a wrong token, fragments, P-256 identities; wpa_supplicant 2.12 for both preparations; the same outcome as an external server |
| CoA relay | `CoaRelayTest`, `CoaIT#aHomeServerDisconnectsItsUserThroughTheRelay`, `ProxyConfigTest` | `./mvnw verify` | a home server's Disconnect-Request to the NAS without its Proxy-State, the ACK back with it, a retransmission answered once, an unknown session NAKed with 503, a forged request dropped; configuration; `CoaRelayTest` with the test as home server and NAS: the ACK or NAK back signed, NAKs with 503 and 506, a retransmission answered again, unproven requests and unknown senders ignored |
| Inner-tunnel proxying | `EapolTestIT#innerUsersOfAProxiedRealmAreCheckedByTheirHomeServer`, `InnerProxyTest` | `./mvnw verify` (Docker) | PEAP (crypto-binding from the home server's keys), TTLS (PAP, MS-CHAPv2, EAP-MSCHAPv2) and TEAP through a home server that alone knows the user, its Reply-Message passed on, wrong passwords rejected; encryption helpers, no answer |
| EAP compared with an external server | `ExternalEapComparisonIT` | `-Pinterop` (an installed `radiusd`) with Docker (`testing/eapol-test`) | the same `eapol_test` profiles against the external server and the RADIUS server, same users file, certificates and secret: PEAPv0/MS-CHAPv2 (TLS 1.2, 1.3), PEAPv0/GTC, the version left to the server, a wrong password, a peer forced to PEAPv1 (rejected by both); TTLS/PAP, TTLS/MS-CHAPv2, a wrong password; EAP-TLS (TLS 1.2, 1.3); each twice on one TLS session: same outcome, matching MPPE keys, both resume, as many inner MS-CHAPv2 rounds; PEAP requiring a client certificate, with and without one; logs in `server/target/eap-comparison` |
| EAP session resumption | `EapTlsTest`, `EapolTestIT#resumption` | `./mvnw verify` (Docker for `EapolTestIT`) | EAP-TLS resumed on TLS 1.2 and 1.3 with the client's keys, counted; PEAP fast reconnect skips MS-CHAPv2 (a wrong password is not asked), reply items of the remembered user, a user rejected since is rejected; `eapol_test -r 1`: EAP-TLS, PEAP (crypto-binding required) and TTLS resume on TLS 1.2 and 1.3, MPPE keys right both times, one inner exchange for PEAP |
| Session identity (CoA), off-heap store | `SessionIdentityTest`, `SessionStoreTest`, `SessionIdentityStateTest`, `StateFootprintIT`, `SessionIdentityIT` (test-harness), `OverloadIT` (linux) | `./mvnw verify`, `-Plinux` | identifying attributes in order of importance, 127-byte limit, broken sections; kept only from state version 7, replaced by every event, first event set once, none in a replica (no chunk allocated); members agree, snapshots keep them; with 3 members: by key, by user (case folded), by page, after a member restarts from a snapshot; member and replica at 2M sessions: heap < 128 MiB, direct < 512 MiB (`StateFootprintIT`, seconds); 2M sessions with identities in 1 GiB containers, ≤ 883 MiB (`OverloadIT`) |
| CoA and Disconnect | `DynamicAuthorizationTest`, `CoaIT` (test-harness) | `./mvnw verify` | a fake NAS checks Request and Message-Authenticator; ACK, NAK with Error-Cause, resent then timeout, a forged ACK ignored, own identifiers per request in flight; with 3 members: by user (both sessions, not another user's), CoA with Session-Timeout, by NAS and Acct-Session-Id, no sessions, unknown attribute (400), wrong token (401), `admin disconnect`; a NAS on RadSec gets the Disconnect-Request on its connection, nothing over UDP; `SimultaneousUseIT`: with `disconnect-oldest` a second device gets in after the first one's session is disconnected and its NAS sent the Stop |
| CoA interop | `ExternalCoaReceiverIT` | `-Pinterop` (an installed `radiusd`; skipped without) | an external RADIUS server as the NAS's CoA receiver checks our Request Authenticator and Message-Authenticator: Disconnect-ACK, CoA-ACK with Session-Timeout, Disconnect-NAK by its policy, a wrong secret dropped (timeout) |
| Proxying | `ProxyConfigTest`, `ProxyIT` | `./mvnw verify` | realms by suffix and prefix, case-folded, `*`, local without a realm; fake home servers: PAP re-encrypted, CHAP-Challenge added, MS-MPPE key re-encrypted for the NAS, NAS Proxy-State kept and ours removed, signed for the NAS; Reject, EAP Challenge with State, realm stripped; answers without Message-Authenticator ignored; a silent home server dead, the next one used, back after Status-Server; load-balance keeps a device on one server; `ProxyRadsecIT`: one RADIUS server proxies to another over RadSec with a client certificate (Accept, Reject), a server certificate without the expected name gets nothing; `RadiusSinkTest`, `ProxyAccountingIT`: only the realm's events forwarded, Acct-Delay-Time raised, Message-Authenticator replaced, realm stripped, failover to the next server, a batch nobody acknowledges fails; with 3 members a proxied user's accounting is committed, answered and forwarded, a local user's is not; `ProxyDiscoveryIT`: a realm's RadSec home server found by NAPTR, SRV and A from a test DNS server (a DTLS record skipped), the retransmission answered; a realm without records not answered and asked only once; forged and malformed answers (another secret, a wrong code or identifier, cut short) counted as invalid and never passed on; a full proxy dropping the request (`busy`) for the NAS to ask again |
| Proxy interop | `ProxyRadsecproxyIT`, `ExternalHomeServerIT`, `ExternalEapComparisonIT#aWholeEapLoginThroughTheProxyKeepsItsKeys` | `./mvnw verify` (Docker: `testing/radsec-client`), `-Pinterop` (an installed `radiusd`) | RadSec to radsecproxy relaying over UDP to a home server: TLS 1.3 with our client certificate, Status-Server, Accept with the MS-MPPE key intact after two re-encryptions; an external RADIUS server as UDP home server: our User-Password and Message-Authenticator accepted, its Accept (Reply-Message) and Reject signed for the NAS, Status-Server answered; a whole PEAP and EAP-TLS login (TLS 1.2 and 1.3) by `eapol_test` through the proxy to the external server as home server: the re-encrypted MS-MPPE keys equal the peer's MSK for both logins, the second resumes at home, a wrong password fails |
| Crypto-binding, client certificates | `PeapCryptoBindingTest`, `CertificateIdentityTest`, `EapTlsTest` | `./mvnw verify` | PRF+ blocks, the Crypto-Binding TLV both ways (another inner key, another nonce, a reflected request fail), the MS-CHAPv2 ISK; binding required without an answer, a broken one, off; certificate names (CN, e-mail, DNS, UPN, `host/`), identity `match`, `certificate` (UPN names the user), `any`; CRL revoked, issuer without CRL (hard, soft fail); OCSP from a test responder (good, revoked, unreachable hard and soft); reload: a certificate without its key kept out, then the renewed pair served, metrics; mismatched key at start |
| RadSec | `RadsecIT`, `RadsecConfigTest`, `RadsecPeersTest`, `StreamConnectionTest`, `RadsecAccountingIT` (test-harness), `RadsecproxyIT` | `./mvnw verify` (Docker for `RadsecproxyIT`: `testing/radsec-client`) | Access-Requests and Status-Server over TLS 1.3 and 1.2 signed with the RadSec secret; 200 requests in flight on one connection; no client certificate or one of another CA: handshake fails; certificate not naming the NAS, NAS entry without RadSec: closed; malformed length closes, unknown codes ignored; handshake timeout; a NAS by certificate alone (accepted by name, never by address); reconnects resume on TLS 1.2 and 1.3, not after `radsec.session.timeout`; accounting over RadSec committed by 3 members and the same Start over UDP a duplicate; radsecproxy 1.11 as the client of `radclient` (PAP accept/reject) and `eapol_test` (PEAP with crypto-binding, TTLS) with MPPE keys intact; radsecproxy's log in `server/target/radsec-client`; without an agent: the NAS entry of a peer by address and certificate (refused without one), each packet to its agent's ring, a full ring pausing a connection until there is room, framing, malformed packets, a TLS handshake through the handshake threads; connections beyond `radsec.connections` refused until one closes |
| TLS and DTLS engine loops | `EngineLoopTest` | `./mvnw verify` | both ends of a TLS stream and a DTLS association driven by `EngineLoop` in memory: packets framed however the bytes arrive, a full receiver stopping the loop with nothing lost, a closed peer, handshake tasks handed off and resumed, the output's limit; one packet per DTLS record, a lost flight sent again, a corrupted record dropped |
| TLS certificates and resumption | `EapTlsTest`, `RadsecIT`, `DtlsIT`, `ProxyRadsecIT`, `TestPkiTest` | `./mvnw verify` | RSA keys on both sides and chains through an intermediate CA (refused without the intermediate), expired and not-yet-valid certificates refused, revocation by CRL and OCSP for EAP-TLS, RadSec and DTLS, the RadSec server certificate reloaded when its files change, a TLS version that is not enabled refused; resumption of EAP sessions until `auth.eap.tls.session.timeout` and not after, of DTLS associations, and of radiusward's own connections to home servers |
| DTLS | `DtlsIT`, `RadsecConfigTest`, `RadsecAccountingIT` and `CoaIT` (test-harness), `RadsecproxyIT` | `./mvnw verify` (Docker for `RadsecproxyIT`: `testing/radsec-client`) | Access-Requests and Status-Server over DTLS 1.2 signed with `radius/dtls`, 50 in flight on one association; lost handshake flights retransmitted by the RADIUS server while the NAS stays silent; no client certificate or one of another CA: handshake fails; a certificate not naming the NAS: no answer; a NAS by certificate alone; a restarted NAS on the same port replacing its association; datagrams outside DTLS and malformed packets discarded; idle and unfinished associations timed out; RadSec and DTLS on one RADIUS server; a Start over DTLS, Interim over RadSec and the Start again over UDP: one session, one duplicate; a Disconnect-Request over the DTLS association; radsecproxy 1.11 forwarding over DTLS for `radclient` (PAP) and `eapol_test` (PEAP, TTLS) with MPPE keys intact |
| RADIUS over TCP | `RadiusTcpIT`, `RadsecAccountingIT`, `RadsecproxyIT#papOverPlainTcp`, `RadsecConfigTest` | `./mvnw verify` (Docker for `RadsecproxyIT`) | Access-Requests and Status-Server with the NAS's secret, the other port's kind discarded, entries without TCP refused, malformed lengths closing; an Interim over TCP in a cluster session; `radclient -P tcp` accept and reject |
| TACACS+ interop | `TacacsInteropIT` (test-harness) | `./mvnw verify` (Docker: `testing/tacacs-client`) | Ansible's `tacacs_plus` (Python) over plain TACACS+: PAP, CHAP, ASCII, authorization by the rules, accounting with a duplicate; a `gotacacs` program (Go) over TLS 1.3 and plain: ASCII logins, authorization, START, STOP and WATCHDOG committed by the cluster, and its PAP (minor version 0) refused with ERROR as RFC 8907 §5.4.2 asks |
| Dynamic clients | `DynamicClientsTest`, `DynamicClientsIT` | `./mvnw verify` (Docker for the IT) | one lookup then the table, networks, negative TTL, expiry, a failing source, the bound; through a RADIUS server without configured NAS and PostgreSQL's `nas` table: first request dropped, retransmission answered with the table's secret |
| IPv6 NAS | `NasRegistryTest`, `Ipv6IT` | `./mvnw verify` | IPv6 entries and ranges longest prefix first beside IPv4, cached repeat lookups, configuration errors; Access-Requests from `[::1]` to a RADIUS server on `::` |
| Login times and usage limits | `LoginTimeTest`, `UsageCountersTest`, `AdmissionTest`, `UsageCountersIT` | `./mvnw verify` (Docker for the IT) | windows past midnight and past Sunday, malformed values; periods in a zone; rejects and Session-Timeout caps from windows, expiry and counters, octets left in a reply attribute, no answer without the counter; the default queries on PostgreSQL |
| IP pools | `IpPoolsTest`, `AdmissionTest`, `IpPoolsIT` | `./mvnw verify` (Docker for the IT) | ranges and configuration; Pool-Name from a group, fixed addresses kept, empty and unreachable pools; on PostgreSQL: same address per device, none of an open session, reuse after the lease, exhaustion, 100 concurrent allocations without duplicates, lease only |
| Rules | `RulesTest`, `AdmissionTest`, `PolicyIT` | `./mvnw verify` | every condition and action, `%{}` expansion, parse errors with their line, reload and a broken edit keeping the previous rules; group conditions and rejects through the handler; through a running server (`PolicyIT`): an Accept shaped by the request, a reject by the user name, a changed file applied and a broken one ignored |
| Request traces | `TracerTest`, `StoreAccessHandlerTest` | `./mvnw verify` | user, NAS and normalized station conditions, expiry, secrets hidden, causes and replies in the trace; the API with its token, limits and errors; decision steps recorded by the handler |
| TOTP | `TotpTest`, `TotpFactorTest`, `PolicyIT` | `./mvnw verify` | RFC 6238 vectors (6 and 8 digits), window, base32, configuration; challenge round with State and prompt, State used once, per user, expiring, replayed and wrong codes, PAP only; appended codes; through a running server (`PolicyIT`): no challenge for a wrong password, the challenge's prompt, the code accepted once, the code after the password in `append` mode |
| Configuration reload | `NasRegistryTest`, `ConfigReloadIT` (server), `ConfigReloadIT` (e2e) | `./mvnw verify`, `-Pe2e` | a new NAS secret and users file answered without a restart, a broken configuration changing nothing, `POST /reload` with its token; SIGHUP to a RADIUS server process making an unknown NAS known |
| Virtual servers | `VirtualServersIT`, `VirtualServerStreamsIT`, `VirtualServerPoolsIT`, `VirtualServerReloadIT`, `VirtualServerCertificatesIT`, `ConfigDatabaseIT` (server); `VirtualServersIT`, `VirtualServersDatabaseIT` (e2e); `ConfigDatabaseOutageIT` (linux); `virtual-server` (`scripts/k8s-tests.sh`) | `./mvnw verify`, `-Pe2e` (the database tests: Docker), `-Plinux`, nightly Kubernetes | each virtual server's ports, NAS entries, stores and pools in one process; on separate processes with a real cluster: logins and accounting on a virtual server's own ports, one added by SIGHUP, back after a restart; from the configuration database, a write through one RADIUS server's API applied on both, read again at a restart, deleted on both; the database down: virtual servers stay, writes refused, resumed after; in Kubernetes, load on a virtual server of the chart while the RADIUS servers roll |
| Proxy transports and rewriting | `ProxyTransportsIT`, `InnerProxyStreamIT`, `ProxyConfigTest` | `./mvnw verify` | a RADIUS server proxying one realm over TCP (rewritten: Calling-Station-Id removed, Operator-Name added, Class removed from the answer) and one over DTLS to another RADIUS server; inner credentials over RadSec and TCP; transport and rewrite configuration errors |
| CUI, reject delay, authentication log | `CuiTest`, `AuthLogTest`, `RejectDelayIT`, `ServerAllocationIT`, `UsageCountersIT` | `./mvnw verify` (Docker for the PostgreSQL part) | pseudonyms per user and operator, on request or always, a store's own kept; a reject after the delay and an accept at once, one answer for a retransmitted request, no allocation for delayed rejects; daily JSON lines with causes, a full queue and a failing target losing entries without waiting, the `auth_log` table |
| IPv6 pools, Expire-After | `IpPoolsTest`, `AdmissionTest`, `IpPoolsIT`, `UsageCountersIT`, `AttributeTextTest` | `./mvnw verify` (Docker for the ITs) | prefix enumeration and configuration, RFC 3162 encoding; IPv4 and IPv6 pools for one user; delegated prefixes held while their router is online; first logins from the exported sessions, Session-Timeout cut, expired and unreachable cases |
| SIM pseudonyms and fast re-authentication | `SimIdentitiesTest`, `AkaEapolIT` | `./mvnw verify` (Docker for the IT) | pseudonyms per method and key, retired keys still decrypting, forged and foreign ones refused; re-authentication identities used once, expiring with the full authentication, stopping at the maximum, bounded; AT_ENCR_DATA; wpa_supplicant with three authentications per method: one full, two fast re-authentications with matching keys |
| EAP-SIM | `EapSimTest`, `AkaEapolIT`, `ExternalEapComparisonIT` | `./mvnw verify` (Docker), `-Pinterop` | a SIM written from GSM-MILENAGE: permanent and asked identities, another key, another version, missing parts, an unavailable store, repeated stored RANDs; wpa_supplicant's simulated SIM with GSM-MILENAGE and with stored triplets; the same stored triplets against the installed external server: both accept with matching MPPE keys, both reject a wrong key |
| EAP-AKA and EAP-AKA′ | `EapAkaTest`, `SimSubscriberTest`, `AkaEapolIT` | `./mvnw verify` (Docker for the IT) | a USIM written from MILENAGE: both methods, the identity request, resynchronisation once, forged MAC, wrong key, malformed and unknown attributes, unavailable store or cluster; keys under both naming schemes; wpa_supplicant's `eapol_test` with its simulated USIM against a three-member cluster: AKA, AKA′ with OP, a USIM ahead of the server, an anonymous identity, a wrong key, an unknown IMSI |
| SIM sequence numbers | `SqnTest`, `SqnIT` | `./mvnw verify` | SEQ steps, floors and resynchronisation, 48 bits, capacity, the version gate, the log applier, snapshots across chunks with an equal digest; two RADIUS servers sharing one sequence on a three-member cluster and a new leader continuing it |
| SIM algorithms | `MilenageTest`, `SimKeysTest` | `./mvnw verify` | MILENAGE test sets 1 and 2 (TS 35.207/35.208), OPc, AUTN, resynchronisation from AUTS, GSM-MILENAGE SRES and Kc, the FIPS 186-2 PRF example, key layouts of SIM, AKA and AKA′ |
| Password formats | `YescryptTest`, `PasswordCheckTest` | `./mvnw verify` | yescrypt and scrypt against the reference's known answers and Debian's `mkpasswd`; MD5-crypt from openssl and mkpasswd; MD5, SMD5, SHA-1, SHA-2, LM |
| Cluster (in-JVM) | `ThreeNodeClusterIT`, `LocalClusterIT`, `ServiceHousekeepingIT` | `./mvnw verify` | real Aeron Cluster members and RADIUS servers in one JVM: commit, failover, snapshot, restart, load; sessions without a Start, late Starts, Interims in reverse order and an Interim older than the tombstone window acknowledged over UDP without moving the session back |
| End-to-end | `testing/e2e-tests` | `./mvnw -Pe2e verify` | separate JVMs from `radiusward.jar`, real `kill -9`: the e2e scenarios in [failure-matrix.md](failure-matrix.md); `VirtualServersDatabaseIT` needs Docker for PostgreSQL (skipped without it, required in CI) |
| Fault injection (Linux) | `testing/linux-tests` | `./mvnw -Plinux verify` / `scripts/linux-tests.sh`, nightly CI | shipped image + compose config in containers: power loss of all members (LazyFS, with a no-fsync negative control), partition, full disk, overload at the memory limits, failover timing, compose smoke ([ADR 0016](../adr/0016-fault-injection-tests.md)) |
| Export | `ExporterIT`, `PostgresExportIT`, `LogPurgeIT`, `LogReplicaSpikeIT` (in-JVM cluster), `PostgresSinkTest` (Testcontainers; skipped without Docker, required in CI) | `./mvnw verify` | lease handover without gap or duplicate, exactly-once rows, admin tools, purge |
| Logging | `NonBlockingLoggingIT` | `./mvnw verify` | async, garbage-free, never blocks on a full ring |
| Benchmarks | `testing/benchmarks`, `-Pbench` | manual | throughput baselines |
| Benchmark scripts | `scripts/tests` (Python standard library) | `python3 -m unittest discover -s scripts/tests` (CI build job) | `bench.py` parses the generators' summaries, judges a step (lost requests, p99, load-limited) and climbs, bisects and retries the ladder as documented, against fake generators; `bench-pages.py` builds the pages, `latest.json` and the badge from a published run |

The store handler's tests (`StoreAccessHandlerTest`, `UserDirectoryTest`, `PasswordChecksTest`, `TotpFactorTest`,
`MsChapAuthenticatorTest`, `EapAuthenticatorTest`, `AdmissionTest`, part of `ReplyEncoderTest`) share
`HandlerFixture`: in-memory stores, a handler with a fixed clock, and request builders. Each covers one part, but
sends its requests through the whole handler as a worker does, so the wiring between the parts is tested too. A new
test of the handler goes to the class of the part it is about.

## Packets in tests

Tests build RADIUS packets with `PacketBuilder` from the published client (`client`, `radiusward-client`), signed as
a NAS or a home server signs them:

```java
PacketBuilder.accessRequest(1).attribute(1, "alice").password("secret").messageAuthenticator().secret(SECRET).build();
PacketBuilder.accessRequest(2).attribute(1, "bob").msChapV2("bob", "secret").secret(SECRET).build();   // or .chap(...)
PacketBuilder.accountingRequest(3).uint32(40, 1).attribute(44, "s-1").secret(SECRET).build();
PacketBuilder.reply(RadiusCode.ACCOUNTING_RESPONSE, request).secret(SECRET).build();
```

Attributes and the Message-Authenticator go on the wire in the order they are added. Accounting-, CoA- and
Disconnect-Requests get their Request Authenticator from the secret, Access-Requests and Status-Server a random one,
replies are signed against their request. `AccountingRequest` (`testing/test-harness`) builds on it with the usual
accounting attributes as an `AccountingEvent`, `RadiusClient` sends requests over UDP, plain TCP or RadSec as a NAS does
(retransmission, over a stream on a new connection; verified answers), and `CoaListener` plays the NAS that receives CoA and Disconnect. Only
tests of the codec itself, of an encoder, or of allocation write packets with
`RadiusPacketEncoder` directly.

## Waiting in tests

A test waits for something to happen with `Await` from `testing/test-support`, never with a loop of its own or a
fixed sleep:

- `Await.until(timeout, what, condition)` polls every 10 ms and fails with `what` once the time is up;
- `Await.value(timeout, what, supplier)` returns the first non-null result;
- `Await.succeeds(timeout, what, attempt)` retries something that throws until it does not, and keeps the last
  failure as the cause;
- `Await.database(url, user, password)`: a container that has started but whose port Colima forwards a moment later.

`what` is what the failure says, so name what was awaited (the condition itself will do). Reading a socket until a
deadline is I/O, not waiting, and stays where it is.

**Wait for the evidence, not for time.** A fixed sleep before asserting that something did *not* happen passes on a
slow runner before the server has even looked (a refused reload, a lookup not asked for, a home server not yet dead),
and one before a fault can come after the load it should hit. Wait for what shows it was handled instead:

- a counter: `radiusward_server_config_reloads_total`, `…_rules_reloads_total`, `…_tacacs_rules_reloads_total` and the
  TLS reload counters say `failed` once a change was refused; `StoreSweep`'s `FAILED`; `AuthStats`' `RECEIVED`;
  `MetricsText.sum` reads one from `/metrics`;
- a state: `DynamicClients.idle()` (nothing queued or in hand), a snapshot counted (`stats().snapshots()`), an export
  caught up (`PostgresExportIT.caughtUp`), a purge `boundedBy` the member that is away, a thread `WAITING`;
- progress: `LoadGenerator.acknowledgedSoFar()` and `TacacsLoad.acknowledgedSoFar()`, then check the load still runs
  before the fault;
- what is checked only when traffic comes (the rules files, the TLS certificates) is driven by sending inside the wait;
- time a component reads through a clock it is given (`DynamicClients`, `find(address, now)`) is moved, not waited for.

A sleep stays where time itself is the subject: a lower bound longer than an interval by construction (5 ms over a
1 ms check), the JDK's TLS session timeout, a scenario's own timing (a retransmission into the reject delay, an
outage, a fault), and "still waiting after a while" checks that fail when the wait ends early.

## Docker and PostgreSQL in tests

A test that needs Docker calls `DockerRequirement.check()` from `testing/test-support` first: it is skipped where
Docker is missing and fails where it is required (`-Dradiusward.require.docker=true`, set by CI), so it never
silently does not run there. A test that needs PostgreSQL takes `Postgres.start()` from the same module: Docker
checked, the project's image (`postgres:17-alpine`) started and accepting connections, with `url()`, `user()`,
`password()` and `connect()`; close it when done. Start it once per class (`@BeforeAll`) and give each test a clean
schema rather than a container of its own. The module keeps Testcontainers optional: a module whose tests use Docker
declares it as well.

A test that only needs the answer to a login sends it with `client`'s `RadiusClient` (see Packets in tests); in the
server's tests `Logins.pap(port, secret, user, password)` does that in one call.

## Certificates and fake peers

Tests that need certificates take them from `TestPki` in `testing/test-peers`: a CA per test, a server certificate
named `radius.<name>.test`, client certificates on demand (with alternative names such as a UPN), CRLs and an OCSP
responder, and `clientContext` for a TLS or DTLS context. A test that needs a RADIUS server answering accounting takes
`UdpResponder`, `StreamResponder` (TCP, or TLS with client certificates) or `DtlsResponder` from the same module rather
than writing one; each keeps what it received and can stay silent, drop requests or close connections. Fakes that
answer Access-Requests or misbehave in a protocol of their own (the EAP test peers) stay with their tests.

## Test images

The images tests run next to radiusward are prebuilt and published, so a test run does not depend on package mirrors
or GitHub downloads: all of them in the public package `ghcr.io/radiusward/radiusward-test-images`, tagged
`<image>-<hash>`, with `<image>-latest` pointing at the newest build. Never for production.

| Image | Dockerfile | Used by | Platforms |
|---|---|---|---|
| `eapol-test` | [testing/eapol-test](../../testing/eapol-test) | `EapolTestIT`, `ExternalEapComparisonIT`, `AkaEapolIT` | amd64, arm64 |
| `radsec-client` | [testing/radsec-client](../../testing/radsec-client) | `RadsecproxyIT`, `ProxyRadsecproxyIT` | amd64, arm64 |
| `tacacs-client` | [testing/tacacs-client](../../testing/tacacs-client) | `TacacsInteropIT` | amd64, arm64 |
| `samba-ad` | [testing/samba-ad](../../testing/samba-ad) | LDAP store and Netlogon tests | amd64, arm64 |
| `linux-test-base` | [Dockerfile.test-base](../../testing/linux-tests/docker/Dockerfile.test-base) | base of `radiusward-test:dev` (LazyFS, iptables) | amd64, arm64 |
| `systemd-base` | [Dockerfile.systemd-base](../../testing/linux-tests/docker/Dockerfile.systemd-base) | base of `radiusward-systemd:dev` | amd64, arm64 |
| `interop-debs` | [testing/interop-debs](../../testing/interop-debs) | `ci.yml`: the interop tests' server packages as `.deb` files, installed without a mirror | amd64 |

- **The hash** is the first 12 hex digits of sha256 over the image's inputs
  ([testing/test-images/images.txt](../../testing/test-images/images.txt): files, or directories without `*.md`) in
  bytewise path order, each as its repository-relative path, a NUL byte, its content and a NUL byte. A changed
  input gives a new tag, so a test never runs an image built from other inputs. `scripts/test-images.sh` and
  `TestImages` (module `testing/test-images`) compute it the same way; `TestImagesTest` pins both to one value.
- **Tests** call `TestImages.image("<image>")`: the published tag when it exists (checked anonymously against the
  registry), otherwise a local build from the Dockerfile, as before. `-Dradiusward.test.images=build` always builds
  locally, `=pull` fails when the tag is missing; the default is `auto`.
- **The Linux images** (`radiusward-test:dev`, `radiusward-systemd:dev`) still carry the jar of the commit under
  test: `scripts/linux-tests.sh` builds them from the published base and copies `/opt/radiusward` from
  `radiusward:dev`, with no package installs.
- **Publishing:** [test-images.yml](../../.github/workflows/test-images.yml) runs on pushes to `main` that change an
  input, weekly and on demand; it builds only the tags that are not published yet and moves `-latest`. Until it has
  run for a change, CI builds the changed image itself. Each image gets three attempts, and the Ubuntu-based ones
  (`linux-test-base`, `systemd-base`, `interop-debs`) update apt through `apt-update.sh`, which switches to other
  mirrors of Ubuntu's archive (mirrors.edge.kernel.org for amd64, mirrors.ocf.berkeley.edu for arm64) when the runner
  cannot reach Ubuntu's own servers.

- **Docker Hub images** the tests use as they are (`postgres:17-alpine`, `apache/kafka`, Testcontainers' clean-up
  container `testcontainers/ryuk`, `prom/prometheus`; [testing/test-images/mirror.txt](../../testing/test-images/mirror.txt))
  are copied into the same package as `mirror-<image>` (`mirror-postgres-17-alpine`), every platform, by the same
  workflow on every run. CI's jobs with Docker tests (`verify`, `e2e`, `linux-tests`) first run
  `scripts/test-images.sh mirror-pull`: each image from the mirror, tagged with its Docker Hub name, so Testcontainers
  finds it on the runner and pulls nothing from Docker Hub, which rate-limits and is sometimes unreachable. An image
  not mirrored yet (new in a pull request) comes from Docker Hub as before, with retries. `TestImageMirrorTest`
  fails when the list lacks PostgreSQL's image or the ryuk version of the Testcontainers in use. Local runs are
  unchanged: Docker keeps the images it pulled.

```bash
scripts/test-images.sh list                 # the images
scripts/test-images.sh tag eapol-test       # eapol-test-<hash>
scripts/test-images.sh ref samba-ad         # the published image, or a local build; prints the reference
scripts/test-images.sh build samba-ad       # build it here
scripts/test-images.sh mirror-pull          # the Docker Hub images from the mirror, as CI does
```

## Published test reports

The integration, end-to-end, fault-injection and Kubernetes suites publish Allure 3 reports with the history of their
last 30 runs to [radiusward.github.io/radiusward-server](https://radiusward.github.io/radiusward-server/); the README
badges link to them ([ADR 0064](../adr/0064-test-reports.md), [plan](../plans/test-reports.md)). The test workflows
upload their JUnit XML on every run (`results-*` artifacts); `reports.yml` turns the results of runs on `main` into the
reports. With `-Preports` (CI does this) the Failsafe tests also write Allure results: every `*IT` carries `@Epic`,
`@Feature` and its ADR as `@Link`, the shared harnesses (`LocalCluster`, `ProcessCluster`, `ContainerCluster`) record
their actions as steps through `Reports.step`, load summaries and, on failure, process and container logs are
attached. New `*IT` classes get an epic and feature too. `scripts/test-reports.sh <results> <site>` builds the same
site locally. On pull requests the `pr-report` job builds the integration and end-to-end reports as the
`test-reports` artifact (not published) and posts an Allure summary with new and flaky tests.

## Coverage

`./mvnw verify` measures unit tests only and enforces the module floors of `radius-codec` (90 % lines,
generated code excluded) and `radius-dictionary` (90 %). Most of the cluster, exporter and sink code is only
reached by the integration tests, so a second, honest measurement covers both:

```bash
./mvnw -Pcoverage verify -Dradiusward.require.docker=true    # report: testing/coverage/target/site/jacoco-aggregate/
```

- The `coverage` profile instruments Failsafe (`jacoco-it.exec`) as well as Surefire and builds one aggregate
  report over all modules in `testing/coverage`. CI's `verify` job runs the whole suite this way, once, with the
  interop tests, and uploads the report.
- The allocation ITs (`*AllocationIT`) are excluded from it: the JaCoCo agent allocates and would fail them.
  They still run in the normal build, and CI's `verify` job runs them afterwards without the agent.
- Generated code (SBE codecs in `io.radiusward.protocol`, hot-attribute accessors) is excluded; the generators
  have their own tests.
- `-Pe2e` processes are not instrumented, so `distribution` (the `main` entry points) shows 0 % here and has no
  floor; `test-harness` is test support and has none either.
- With the repository secret `SONAR_TOKEN`, the CI `verify` job also sends the analysis and this aggregate
  report to SonarQube Cloud ([dashboard](https://sonarcloud.io/project/overview?id=radiusward_radiusward-server)):
  quality gate, coverage of new code, duplication and maintainability, on `main` and on pull requests from the
  repository. Pull requests from forks have no token and are not analysed; the floors below still apply to them.
  Generated sources, `testing/**` and `distribution/**` (coverage) are excluded, as here.
- Every module with production code is in the aggregate; `auth-api`, the identity stores and the Netlogon verifier
  joined it on 2026-11-10 (94.8 %, store-file 98.8, store-sql 88.8, store-ldap 86.9, verifier-netlogon 87.4).
- `testing/coverage/floors.properties` holds a line floor per module and for the total, a few points below the
  measured value; `check-floors.sh` fails the build below any of them. Raise a floor when a module gains
  tests; never lower one to let a change pass.

Measured 2026-11-18 (lines / branches): total 93.6 / 83.8 %; units 100 / 95.5, common 99.0 / 92.1,
store-file 98.8 / 96.9, admin-cli 98.0 / 88.5, auth-api 97.4 / 87.8, radius-codec 96.6 / 93.3, cluster-service
96.3 / 84.8, sink-radius 96.2 / 79.4, sink-file 96.2 / 87.5, radius-codegen 95.4 / 82.8, server 94.5 / 84.7,
radius-dictionary 94.5 / 84.8, exporter 93.9 / 80.9, sink-postgres 93.6 / 79.4, store-sql 92.5 / 78.3, radclient
92.5 / 79.4, export-api 90.6 / 77.3, cluster-node 89.7 / 78.6, verifier-netlogon 86.5 / 68.4, store-ldap 86.4 / 81.2.
`ServerMain` is covered in-process by `ServerMainIT` (configuration, management API, SIGHUP reload, drain); what is
left uncovered needs fault injection (a TLS exporter or a DNS lookup failing, a JDK engine's task timing).

The first measurement (2026-11-08, total 87 %) found untested configuration validation (`ServerConfig`,
`ClusterNodeConfig`), admin command paths and exporter decisions, now tested (`ServerConfigTest`,
`ClusterNodeConfigTest`, `ExportDecisionsTest`, `ExportVerifierTest`), and two bugs: a PostgreSQL partition cached by
a rolled-back transaction sent later good rows to quarantine, and the admin client did not reconnect after the
cluster closed its idle session. The review of 2026-11-14 added tests for what no test ran: CoA with vendor attributes,
to devices behind network entries and over IPv6, and its failure outcomes (`CoaServiceTest`,
`DynamicAuthorizationTest`); the housekeeping timer and RADIUS servers that disagree on a device identity
(`ServiceHousekeepingIT`); a fenced and a failed sink write and the export metrics (`ExporterIT` with a test sink);
numeric and negated check items; TTLS with inner CHAP and store outages. It found two bugs: vendor blocks with
`format=Extended-Vendor-Specific-N` could not be loaded, and the benchmark harness read sizes in kB as zero. Still
untested: TEAP's Basic-Password-Auth retry after a store outage (needs a TEAP peer in Java; `EapolTestIT` covers the
exchange itself) and the exporter stepping back after missed lease renewals.

## Vendor fixtures

`radius-codec/src/test/resources/fixtures/<vendor>/<event>.fixture`:

```text
# Cisco IOS-XE ISG, PPPoE subscriber session start.
# SYNTHETIC: built from the Cisco ISG RADIUS attribute documentation, not a capture.
identifier: 17
attributes:
  Acct-Status-Type: Start          # dictionary names; VALUE names or numbers for integers
  Framed-IP-Address: 100.64.0.10
  Cisco.AVPair: connect-progress=Call Up
  Ruckus.BSSID: 0x2c5d93000010     # 0x... for raw bytes
packet: 0411...                     # signed with secret "testing123"; written by -Dfixtures.update=true
expect:
  statusType: 1                     # AccountingFields field name → expected value
  ciscoAvPair: a|b                  # repeated fields joined with |
  outputOctets64: 13958643712       # <name>Octets64 combines the counter with its gigawords
```

The test rebuilds the packet from `attributes:` and requires it to equal `packet:` byte for byte, so an
unintended encoder change fails. Use `-Dfixtures.update=true` only after an intended change, and review
the diff.

### Replacing synthetic fixtures with captures

All current fixtures are **synthetic** (built from vendor documentation). They encode what is known of each device:
Aruba writes MACs without separators and sends no Class in accounting; Ubiquiti UniFi puts the AP MAC in
NAS-Identifier and links roaming with Acct-Multi-Session-Id; Open-Mesh sends an **empty** NAS-Identifier (length 2 —
decoded fine, treated as no identity); a MikroTik hotspot's Called-Station-Id is the hotspot server name, not a
MAC. `UdpAgentTest` pins, per vendor, the attribute sent in every packet (for `nas.<name>.identity`) and fails when a
fixture vendor has none. Open questions only captures can settle: whether MikroTik hotspot counts octets from the
router's side (reported by deployments; radiusward stores the values as sent), and whether Meraki sends
Called-Station-Id in Interim/Stop. Real captures are better; see
[vendor-captures.md](vendor-captures.md) for capturing, `radclient decode --fixture --anonymise` and the
review checklist.

## Latency in containers (Phase 2)

Compose stack, small profile (members 1 CPU / 1 GiB, RADIUS servers 384 MiB), Colima VM on an Apple M4 Pro
(8 CPU, 12 GiB). `radclient load` from the tools container through both RADIUS servers, 30 s per run; latency is
request sent → verified Accounting-Response. Idle CPU: RADIUS server container 5 s after start, no traffic.

| `archive.file.sync.level` | `server.idle.strategy` | 200 req/s p50 / p99 | 2,000 req/s p50 / p99 | RADIUS server idle CPU |
|---|---|---|---|---|
| 2 | `sleep-1ms` | 6.5 / 45 ms | 2.7 / 58 ms | 5.2 % |
| 2 | `backoff-100us` | 5.3 / 37 ms | **1.6 / 47 ms** | 6.0 % |
| 1 | `sleep-1ms` | 6.3 / 40 ms | 2.2 / 52 ms | 6.1 % |
| 1 | `backoff-100us` | 5.1 / 43 ms | 1.3 / 51 ms | 6.1 % |
| 0 | `sleep-1ms` | 5.8 / 48 ms | 2.2 / 60 ms | 6.0 % |
| 0 | `backoff-100us` | 4.9 / 54 ms | 1.0 / 73 ms | 6.3 % |

- **Default chosen:** `backoff-100us` for small and standard (was a 1 ms sleep): lower p50 for well under one
  percentage point of idle CPU. `busy-spin` stays limited to the large profile.
- **fsync** costs almost nothing here because the VM's disk is backed by the macOS page cache. On real disks
  the fsync of each batch is what bounds commit latency; measure on the target hardware (SSD with power-loss
  protection recommended). Keep level 2 regardless: lower levels lose acknowledged events on power loss
  (`PowerLossIT`).
- Throughput: ~32k requests/s served with all members at one CPU each (`OverloadIT`); a single `radclient
  load` process tops out around 8k/s, so use several (`--first-session`).
- p99 is dominated by scheduling jitter of one-CPU containers on a shared VM, not by radiusward's code path.

## Export throughput (Phase 3)

`ExportThroughputIT`: compose-like containers (members 1 CPU / 1 GiB), PostgreSQL 17 in a container on the same
Colima VM; a backlog of ~75k events (15k sessions, 20 s at 3k/s) built with PostgreSQL down, then drained.

| Variant | Drain rate | Rows | Bytes per event row | Bytes per session row |
|---|---|---|---|---|
| `sessions` (default) | ~27k events/s | 15,000 sessions | — | ~750 B |
| `sessions+events`, residual JSON | ~18.8k events/s | + 74,884 events | ~300 B | ~740 B |
| `sessions+events`, raw attribute bytes | ~18.6k events/s | + 74,884 events | ~380 B | ~740 B |
| `sessions+events`, typed columns only | ~18.5k events/s | + 74,883 events | ~300 B | ~740 B |

- Every variant drains 6–9× faster than this intake, and far faster than the reference load (8.3k/s worst case).
- The load generator only sends attributes that have typed columns, so the residual JSON is empty in the variants above
  and costs nothing. Since 2026-12-09 a fifth variant adds `radclient load --vendor cisco-bng` (a dozen synthetic Cisco
  AVPairs, about 520 bytes of JSON per event); real captures (P2.8) would be better still. Raw bytes add ~80 B per
  event.
- Session rows include index and dead-tuple overhead from updates (every session was updated ~5 times).
- Since 2026-12-08 the backlog is 90 s of intake (about 95 MB of log) and the drain is timed by the exporting
  member's own counters, read every ~100 ms from inside its container, from its first rows written to a lag of 0;
  the time until the first rows (PostgreSQL starting, the exporter's reconnect back-off) is printed apart. Before,
  the clock started with PostgreSQL over a 20 s backlog polled once a second, and the variants' 3 and 7 s drain times
  swapped from night to night: the table above is from that method, the nightly run prints the new one.
- Not yet measured: GIN and expression indexes, a separate payload table, binary `COPY` — left for Phase 3b,
  they matter only for attribute-heavy history.

## Benchmark baseline (Phase 0)

Apple M4 Pro, JDK 21, JMH 1 fork, 3 × 1 s measurement; packet: ~200 byte Cisco interim update.

| Benchmark | Throughput |
|---|---|
| `validate` | ~63 ops/µs |
| `extract` | ~13 ops/µs |
| `encodeResponse` | ~9.6 ops/µs |
| `verifyAuthenticator` | ~3.4 ops/µs |
| `fullReceivePath` (validate + verify + extract + respond) | **~2.2 ops/µs ≈ 2.2 M packets/s per core** |

MD5 dominates. The reference peak load is ~16k requests/s, so one core has >100× headroom. Re-run after
codec changes and compare with `-prof gc` to confirm zero allocation (`gc.alloc.rate.norm ≈ 0`).
