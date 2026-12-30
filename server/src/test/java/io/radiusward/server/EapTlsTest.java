/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.IdentityStore;
import io.radiusward.eap.EapPacket;
import io.radiusward.eap.EapTlsPeer;
import io.radiusward.eap.MsChap;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.codec.attributes.Ietf;
import io.radiusward.testing.Await;
import io.radiusward.testing.TestPki;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.agrona.collections.IntHashSet;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** EAP-TLS (RFC 5216, RFC 9190) through the handler, with a JDK TLS client as the peer. */
class EapTlsTest {

    static final byte[] SECRET = AuthAgentTest.SECRET;

    @TempDir
    static Path dir;

    static TestPki pki;
    static TestPki other;

    private final HandlerFixture.MemoryStore store = new HandlerFixture.MemoryStore();
    private final AccessContext context = new AccessContext();
    private final NasClient nas = AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OFF)
            .clients()
            .iterator()
            .next();

    @BeforeAll
    static void certificates() throws Exception {
        pki = new TestPki(dir, "corp");
        other = new TestPki(dir, "other");
    }

    private StoreAccessHandler handler(int fragmentSize, boolean requireUser, int maxMessage) {
        return handler(fragmentSize, requireUser, maxMessage, List.of("tls", "md5"), Map.of(), Map.of(), Map.of());
    }

    private StoreAccessHandler handler(
            int fragmentSize,
            boolean requireUser,
            int maxMessage,
            List<String> methods,
            Map<String, Boolean> mschap,
            Map<String, io.radiusward.auth.CredentialVerifier> verifiers,
            Map<String, String> storeVerifiers) {
        return handler(fragmentSize, requireUser, maxMessage, methods, mschap, verifiers, storeVerifiers, List.of(26));
    }

    private StoreAccessHandler handler(
            int fragmentSize,
            boolean requireUser,
            int maxMessage,
            List<String> methods,
            Map<String, Boolean> mschap,
            Map<String, io.radiusward.auth.CredentialVerifier> verifiers,
            Map<String, String> storeVerifiers,
            List<Integer> peapInner) {
        EapTlsConfig tls = tlsConfig != null
                ? tlsConfig
                : new EapTlsConfig(
                        EapTlsConfig.context(pki.serverPem, pki.serverKey, pki.caPem),
                        List.of("TLSv1.2", "TLSv1.3"),
                        fragmentSize,
                        maxMessage,
                        requireUser);
        Map<String, IdentityStore> stores = new LinkedHashMap<>();
        stores.put("main", store);
        AuthStores auth = new AuthStores(
                stores,
                List.of("main"),
                Map.of(),
                chap,
                cacheTtl,
                1000,
                12,
                Map.<String, IntHashSet>of(),
                mschap,
                verifiers,
                storeVerifiers,
                EapConfig.basic(methods, Duration.ofSeconds(30), 1000, 200, tls)
                        .withPeap(peapInner, binding, peapCertificate)
                        .withTeapInner(teapInner),
                AuthPlugins.NONE);
        lastStores = auth;
        return new StoreAccessHandler(auth, HandlerFixture.DICTIONARY, System::currentTimeMillis);
    }

    private AuthStores lastStores;

    /** What {@link #peap()} uses, for a handler with a clock of the test's own. */
    private AuthStores peapStores() throws Exception {
        peap();
        return lastStores;
    }

    /** Each round's trace, when a test traces the conversation (ADR 0052): a new trace per round, as a server makes. */
    private List<Tracer.Trace> traced;

    /**
     * Past this second's cap from the second round on, as the tracer takes a request with a State then; {@code
     * firstCapped}: the first round was over the cap too, so it has no trace at all.
     */
    private boolean laterOverCap;

    private boolean firstCapped;

    private int handle(StoreAccessHandler h, EapPacket eap, byte[] state) {
        byte[] request = HandlerFixture.eapRequest(eap, state);
        context.reset(new UnsafeBuffer(request), 0, request.length, nas);
        if (traced != null && !(firstCapped && state == null)) {
            Tracer.Trace t = new Tracer.Trace();
            t.overCap = laterOverCap && state != null;
            context.trace(t);
            traced.add(t);
        } else {
            context.trace(null);
        }
        lastRequest = request;
        return h.handle(context);
    }

    private byte[] lastRequest;
    private Peap.Binding binding = Peap.Binding.OPTIONAL;
    /** {@code auth.eap.teap.inner} for the handlers made next. */
    private List<Integer> teapInner = EapConfig.DEFAULT_TEAP_INNER;

    private EapTlsConfig tlsConfig;
    private Duration cacheTtl = Duration.ofSeconds(5);
    /** Stores whose cleartext passwords may answer CHAP (auth.store.<name>.chap). */
    private Map<String, Boolean> chap = Map.of();

    private RadiusPacket reply() {
        int length = context.replyAttributesLength();
        byte[] packet = new byte[RadiusPacket.HEADER_LENGTH + length];
        packet[0] = 2;
        packet[2] = (byte) (packet.length >> 8);
        packet[3] = (byte) packet.length;
        context.replyBuffer().getBytes(RadiusPacket.HEADER_LENGTH, packet, RadiusPacket.HEADER_LENGTH, length);
        RadiusPacket p = new RadiusPacket();
        p.wrap(new UnsafeBuffer(packet), 0, packet.length);
        return p;
    }

    private byte[] state() {
        RadiusPacket r = reply();
        int at = r.findAttribute(24);
        byte[] s = new byte[(r.buffer().getByte(at + 1) & 0xFF) - 2];
        r.buffer().getBytes(at + 2, s);
        return s;
    }

    /** Runs a whole conversation; returns the final code. */
    private int converse(StoreAccessHandler h, String identity, EapTlsPeer client) throws Exception {
        return converse(h, identity, client, EapTls.TYPE);
    }

    private EapPacket lastResponse;
    private byte[] lastState;
    /** Rewrites each answer of the peer before it is sent (a peer claiming another method version). */
    private java.util.function.UnaryOperator<byte[]> tamper = a -> a;
    /** {@code auth.eap.peap.client.certificate} for the handlers made next. */
    private boolean peapCertificate;

    private int converse(StoreAccessHandler h, String identity, EapTlsPeer client, int type) throws Exception {
        return proceed(h, client, type, handle(h, HandlerFixture.identity(1, identity), null));
    }

    /** Goes on with a conversation whose last request had {@code code}, up to its final code. */
    private int proceed(StoreAccessHandler h, EapTlsPeer client, int type, int code) throws Exception {
        int rounds = 0;
        while (code == AccessHandler.CHALLENGE && rounds++ < 300) {
            EapPacket request = EapPacket.from(reply());
            assertThat(request.type()).isEqualTo(type);
            byte[] answer = tamper.apply(client.answer(request.data()));
            lastResponse = new EapPacket(EapPacket.CODE_RESPONSE, request.identifier(), type, answer);
            lastState = state();
            code = handle(h, lastResponse, lastState);
        }
        return code;
    }

    /** RFC 2548 §2.4.2 in reverse, as a NAS does. */
    private byte[] mppe(int type) throws Exception {
        RadiusPacket p = reply();
        byte[] value = null;
        for (int pos = p.attributesOffset();
                pos < p.attributesEnd();
                pos += p.buffer().getByte(pos + 1) & 0xFF) {
            if ((p.buffer().getByte(pos) & 0xFF) == 26
                    && p.buffer().getInt(pos + 2, java.nio.ByteOrder.BIG_ENDIAN) == 311
                    && (p.buffer().getByte(pos + 6) & 0xFF) == type) {
                value = new byte[(p.buffer().getByte(pos + 7) & 0xFF) - 2];
                p.buffer().getBytes(pos + 8, value);
            }
        }
        assertThat(value).as("MS-MPPE key " + type).isNotNull();
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] plain = new byte[value.length - 2];
        byte[] previous = null;
        for (int block = 0; block < plain.length; block += 16) {
            md5.update(SECRET);
            if (previous == null) {
                md5.update(lastRequest, 4, 16);
                md5.update(value, 0, 2);
            } else {
                md5.update(previous);
            }
            byte[] b = md5.digest();
            for (int i = 0; i < 16; i++) {
                plain[block + i] = (byte) (value[2 + block + i] ^ b[i]);
            }
            previous = Arrays.copyOfRange(value, 2 + block, 2 + block + 16);
        }
        return Arrays.copyOfRange(plain, 1, 1 + plain[0]);
    }

    private void assertKeys(EapTlsPeer client) throws Exception {
        assertKeys(client, EapTls.TYPE);
    }

    private void assertKeys(EapTlsPeer client, int type) throws Exception {
        byte[] msk = client.msk(type);
        assertThat(mppe(17)).as("MS-MPPE-Recv-Key = MSK[0..32]").isEqualTo(Arrays.copyOfRange(msk, 0, 32));
        assertThat(mppe(16)).as("MS-MPPE-Send-Key = MSK[32..64]").isEqualTo(Arrays.copyOfRange(msk, 32, 64));
    }

    @Test
    void tls13WithAClientCertificate() throws Exception {
        store.user("alice@corp.test", List.of(), List.of(new AttributeItem("Filter-Id", "=", "staff")));
        StoreAccessHandler h = handler(1024, false, 65_536);
        EapTlsPeer client = new EapTlsPeer(
                TestPki.clientContext(pki.client("alice@corp.test"), pki.ca),
                "radius.test",
                0,
                "TLSv1.3",
                1024,
                null,
                0);
        assertThat(converse(h, "alice@corp.test", client)).isEqualTo(AccessHandler.ACCEPT);
        assertThat(EapPacket.from(reply()).code()).isEqualTo(EapPacket.CODE_SUCCESS);
        assertThat(reply().findAttribute(11))
                .as("the store's reply items still apply")
                .isPositive();
        assertKeys(client);
    }

    @Test
    void tls12AndACertificateOnlyUser() throws Exception {
        StoreAccessHandler h = handler(1024, false, 65_536);
        EapTlsPeer client = new EapTlsPeer(
                TestPki.clientContext(pki.client("device-17"), pki.ca), "radius.test", 0, "TLSv1.2", 1024, null, 0);
        assertThat(converse(h, "device-17", client))
                .as("in no store, but a valid certificate")
                .isEqualTo(AccessHandler.ACCEPT);
        assertKeys(client);
    }

    @Test
    void smallFragmentsBothWays() throws Exception {
        StoreAccessHandler h = handler(100, false, 65_536);
        EapTlsPeer client = new EapTlsPeer(
                TestPki.clientContext(pki.client("bob"), pki.ca), "radius.test", 0, "TLSv1.3", 90, null, 0);
        assertThat(converse(h, "bob", client)).isEqualTo(AccessHandler.ACCEPT);
        assertKeys(client);
    }

    @Test
    void untrustedOrMissingClientCertificatesFail() throws Exception {
        StoreAccessHandler h = handler(1024, false, 65_536);
        EapTlsPeer stranger = new EapTlsPeer(
                TestPki.clientContext(other.client("mallory"), pki.ca), "radius.test", 0, "TLSv1.3", 1024, null, 0);
        assertThat(converse(h, "mallory", stranger)).isEqualTo(AccessHandler.REJECT);
        assertThat(EapPacket.from(reply()).code()).isEqualTo(EapPacket.CODE_FAILURE);
        assertThat(context.reason())
                .as("the server names its CAs, so a device keeps a certificate of another one to itself")
                .isEqualTo("no client certificate");

        EapTlsPeer anonymous =
                new EapTlsPeer(TestPki.clientContext(null, pki.ca), "radius.test", 0, "TLSv1.2", 1024, null, 0);
        assertThat(converse(h, "nobody", anonymous)).isEqualTo(AccessHandler.REJECT);
        assertThat(context.reason()).isEqualTo("no client certificate");
    }

    @Test
    void requiredUsersAndMessageLimits() throws Exception {
        StoreAccessHandler strict = handler(1024, true, 65_536);
        EapTlsPeer client = new EapTlsPeer(
                TestPki.clientContext(pki.client("carol"), pki.ca), "radius.test", 0, "TLSv1.3", 1024, null, 0);
        assertThat(converse(strict, "carol", client)).as("not in a store").isEqualTo(AccessHandler.REJECT);

        StoreAccessHandler tiny = handler(100, false, 300);
        EapTlsPeer big = new EapTlsPeer(
                TestPki.clientContext(pki.client("dave"), pki.ca), "radius.test", 0, "TLSv1.3", 90, null, 0);
        assertThat(converse(tiny, "dave", big))
                .as("a message over auth.eap.tls.max.message")
                .isEqualTo(AccessHandler.REJECT);
    }

    // ---- identity and certificate, revocation, reload (ADR 0033) --------------------------------

    private StoreAccessHandler tlsWith(TlsCredentials credentials, CertificateIdentity.Check identity) {
        tlsConfig = new EapTlsConfig(credentials, List.of("TLSv1.2", "TLSv1.3"), 1024, 65_536, false, identity);
        return handler(1024, false, 65_536);
    }

    private int tls(StoreAccessHandler h, String identity, TestPki.Issued certificate) throws Exception {
        return converse(
                h,
                identity,
                new EapTlsPeer(TestPki.clientContext(certificate, pki.ca), "radius.test", 0, "TLSv1.3", 1024, null, 0));
    }

    @Test
    void theIdentityMustNameTheCertificate() throws Exception {
        StoreAccessHandler h = handler(1024, false, 65_536);
        TestPki.Issued laptop = pki.client("laptop-1");
        assertThat(tls(h, "laptop-1", laptop)).isEqualTo(AccessHandler.ACCEPT);
        assertThat(tls(h, "laptop-2", laptop))
                .as("another device's identity with this certificate")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(tls(h, "anonymous", laptop)).isEqualTo(AccessHandler.REJECT);
        assertThat(context.reason()).isEqualTo("identity is not a name of the client certificate");
    }

    @Test
    void theCertificateNamesTheUserOrAnyCertificateWillDo() throws Exception {
        store.user("alice@corp.test", List.of(), List.of(new AttributeItem("Filter-Id", "=", "staff")));
        TestPki.Issued alice = pki.client("Alice Smith", TestPki.upn("alice@corp.test"));
        StoreAccessHandler byCertificate = tlsWith(
                EapTlsConfig.context(pki.serverPem, pki.serverKey, pki.caPem), CertificateIdentity.Check.CERTIFICATE);
        assertThat(tls(byCertificate, "anonymous@corp.test", alice)).isEqualTo(AccessHandler.ACCEPT);
        assertThat(reply().findAttribute(11))
                .as("alice's reply items, found by the UPN")
                .isPositive();

        StoreAccessHandler any =
                tlsWith(EapTlsConfig.context(pki.serverPem, pki.serverKey, pki.caPem), CertificateIdentity.Check.ANY);
        assertThat(tls(any, "whoever", pki.client("laptop-9"))).isEqualTo(AccessHandler.ACCEPT);
    }

    /** A server certificate of {@code issuer}'s with this key, written with {@code chain} after it, and its key. */
    private TlsCredentials server(
            String name,
            TestPki.Issued issuer,
            TestPki.KeyType keyType,
            Duration sessionTimeout,
            TestPki.Issued... chain)
            throws Exception {
        java.time.Instant now = java.time.Instant.now();
        TestPki.Issued server = pki.issue(
                "radius." + name + ".test",
                issuer,
                keyType,
                true,
                now.minus(1, java.time.temporal.ChronoUnit.HOURS),
                now.plus(1, java.time.temporal.ChronoUnit.DAYS));
        TestPki.Issued[] all = new TestPki.Issued[chain.length + 1];
        all[0] = server;
        System.arraycopy(chain, 0, all, 1, chain.length);
        return new TlsCredentials(
                "auth.eap.tls.",
                TestPki.writeChain(dir.resolve(name + ".pem"), all),
                TestPki.writeKey(dir.resolve(name + ".key"), server),
                pki.caPem,
                List.of(),
                TlsCredentials.Revocation.NONE,
                null,
                false,
                Duration.ZERO,
                sessionTimeout);
    }

    private int tls(StoreAccessHandler h, String identity, javax.net.ssl.SSLContext device, String protocol)
            throws Exception {
        return converse(h, identity, new EapTlsPeer(device, "radius.test", 0, protocol, 1024, null, 0));
    }

    @Test
    void rsaKeysOnBothSides() throws Exception {
        StoreAccessHandler h =
                tlsWith(server("rsa", pki.ca, TestPki.KeyType.RSA, null), CertificateIdentity.Check.MATCH);
        TestPki.Issued laptop = pki.client("rsa-laptop-1", TestPki.KeyType.RSA);
        for (String protocol : new String[] {"TLSv1.2", "TLSv1.3"}) {
            assertThat(tls(h, "rsa-laptop-1", TestPki.clientContext(laptop, pki.ca), protocol))
                    .as(protocol)
                    .isEqualTo(AccessHandler.ACCEPT);
        }
    }

    @Test
    void certificatesChainToTheCaThroughAnIntermediate() throws Exception {
        TestPki.Issued intermediate = pki.intermediate();
        StoreAccessHandler h = tlsWith(
                server("chained", intermediate, TestPki.KeyType.EC, null, intermediate),
                CertificateIdentity.Check.MATCH);
        java.time.Instant now = java.time.Instant.now();
        TestPki.Issued laptop = pki.issue(
                "chained-laptop-1",
                intermediate,
                TestPki.KeyType.RSA,
                false,
                now.minus(1, java.time.temporal.ChronoUnit.HOURS),
                now.plus(1, java.time.temporal.ChronoUnit.DAYS));
        assertThat(tls(
                        h,
                        "chained-laptop-1",
                        TestPki.chainContext(List.of(laptop, intermediate), pki.ca, "TLS"),
                        "TLSv1.3"))
                .as("the device sends its intermediate: trusted through the root alone")
                .isEqualTo(AccessHandler.ACCEPT);
        assertThat(tls(h, "chained-laptop-1", TestPki.clientContext(laptop, pki.ca), "TLSv1.3"))
                .as("without its intermediate the chain does not reach the root")
                .isEqualTo(AccessHandler.REJECT);
    }

    @Test
    void certificatesOutsideTheirValidityFail() throws Exception {
        StoreAccessHandler h = handler(1024, false, 65_536);
        java.time.Instant now = java.time.Instant.now();
        TestPki.Issued expired = pki.issue(
                "old-laptop-1",
                pki.ca,
                TestPki.KeyType.EC,
                false,
                now.minus(30, java.time.temporal.ChronoUnit.DAYS),
                now.minus(1, java.time.temporal.ChronoUnit.DAYS));
        TestPki.Issued notYet = pki.issue(
                "new-laptop-1",
                pki.ca,
                TestPki.KeyType.EC,
                false,
                now.plus(1, java.time.temporal.ChronoUnit.DAYS),
                now.plus(30, java.time.temporal.ChronoUnit.DAYS));
        assertThat(tls(h, "old-laptop-1", expired)).as("expired").isEqualTo(AccessHandler.REJECT);
        assertThat(context.reason()).isEqualTo("client certificate expired");
        assertThat(tls(h, "new-laptop-1", notYet)).as("not valid yet").isEqualTo(AccessHandler.REJECT);
        assertThat(context.reason()).isEqualTo("client certificate not valid yet");
    }

    @Test
    void sessionsAreNotResumedAfterTheSessionTimeout() throws Exception {
        // the bound ADR 0035 sets on a revoked certificate or a changed password: past it, a full handshake
        StoreAccessHandler h = tlsWith(
                server("short", pki.ca, TestPki.KeyType.EC, Duration.ofSeconds(2)), CertificateIdentity.Check.MATCH);
        javax.net.ssl.SSLContext device = TestPki.clientContext(pki.client("laptop-7"), pki.ca);
        assertThat(tls(h, "laptop-7", device, "TLSv1.2")).isEqualTo(AccessHandler.ACCEPT);
        Thread.sleep(20); // the session must be older than the next conversation
        assertThat(tls(h, "laptop-7", device, "TLSv1.2")).isEqualTo(AccessHandler.ACCEPT);
        assertThat(resumptions(h)).as("resumed within the timeout").isEqualTo(1);
        Thread.sleep(3_100);
        assertThat(tls(h, "laptop-7", device, "TLSv1.2")).isEqualTo(AccessHandler.ACCEPT);
        assertThat(resumptions(h)).as("a full handshake after it").isEqualTo(1);
    }

    private static long resumptions(StoreAccessHandler h) {
        var metrics = new io.radiusward.common.management.PrometheusWriter();
        h.writeMetrics(metrics, "1");
        java.util.regex.Matcher m = java.util.regex.Pattern.compile(
                        "radiusward_server_eap_tls_resumptions_total\\{server=\"1\"\\} (\\d+)")
                .matcher(metrics.finish());
        return m.find() ? Long.parseLong(m.group(1)) : -1;
    }

    private TlsCredentials revocation(
            List<Path> crls, TlsCredentials.Revocation revocation, java.net.URI ocsp, boolean softFail) {
        return new TlsCredentials(
                pki.serverPem, pki.serverKey, pki.caPem, crls, revocation, ocsp, softFail, Duration.ZERO);
    }

    @Test
    void revokedCertificatesFailAgainstACrl() throws Exception {
        TestPki.Issued good = pki.client("good-1");
        TestPki.Issued revoked = pki.client("stolen-1");
        Path crl = pki.crl(dir.resolve("corp.crl"), revoked);
        StoreAccessHandler h = tlsWith(
                revocation(List.of(crl), TlsCredentials.Revocation.CRL, null, false), CertificateIdentity.Check.MATCH);
        assertThat(tls(h, "good-1", good)).isEqualTo(AccessHandler.ACCEPT);
        assertThat(tls(h, "stolen-1", revoked)).isEqualTo(AccessHandler.REJECT);
        assertThat(context.reason()).isEqualTo("client certificate revoked");

        Path foreign = other.crl(dir.resolve("other.crl"));
        StoreAccessHandler noCrl = tlsWith(
                revocation(List.of(foreign), TlsCredentials.Revocation.CRL, null, false),
                CertificateIdentity.Check.MATCH);
        assertThat(tls(noCrl, "good-1", good))
                .as("no CRL of its issuer: unknown status fails")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(context.reason()).isEqualTo("client certificate's revocation status unknown");
        StoreAccessHandler soft = tlsWith(
                revocation(List.of(foreign), TlsCredentials.Revocation.CRL, null, true),
                CertificateIdentity.Check.MATCH);
        assertThat(tls(soft, "good-1", good))
                .as("soft fail: unknown status passes")
                .isEqualTo(AccessHandler.ACCEPT);
    }

    @Test
    void revokedCertificatesFailAgainstAnOcspResponder() throws Exception {
        TestPki.Issued good = pki.client("good-2");
        TestPki.Issued revoked = pki.client("stolen-2");
        com.sun.net.httpserver.HttpServer responder =
                pki.ocspResponder(java.util.Set.of(revoked.certificate().getSerialNumber()));
        try {
            java.net.URI url = java.net.URI.create(
                    "http://127.0.0.1:" + responder.getAddress().getPort() + "/");
            StoreAccessHandler h = tlsWith(
                    revocation(List.of(), TlsCredentials.Revocation.OCSP, url, false), CertificateIdentity.Check.MATCH);
            int before = pki.ocspRequests.get();
            assertThat(tls(h, "good-2", good)).isEqualTo(AccessHandler.ACCEPT);
            assertThat(pki.ocspRequests.get()).as("the responder was asked").isGreaterThan(before);
            assertThat(tls(h, "stolen-2", revoked)).isEqualTo(AccessHandler.REJECT);
            assertThat(context.reason()).isEqualTo("client certificate revoked");
        } finally {
            responder.stop(0);
        }
        java.net.URI down = java.net.URI.create("http://127.0.0.1:9/");
        StoreAccessHandler hard = tlsWith(
                revocation(List.of(), TlsCredentials.Revocation.OCSP, down, false), CertificateIdentity.Check.MATCH);
        assertThat(tls(hard, "good-2", good)).as("responder unreachable").isEqualTo(AccessHandler.REJECT);
        assertThat(context.reason()).isEqualTo("client certificate's revocation status unknown");
        StoreAccessHandler soft = tlsWith(
                revocation(List.of(), TlsCredentials.Revocation.OCSP, down, true), CertificateIdentity.Check.MATCH);
        assertThat(tls(soft, "good-2", good))
                .as("responder unreachable, soft fail")
                .isEqualTo(AccessHandler.ACCEPT);
    }

    @Test
    void certificatesAreReloadedWhenTheirFilesChange() throws Exception {
        Path chain = dir.resolve("reload.pem");
        Path key = dir.resolve("reload.key");
        java.nio.file.Files.copy(pki.serverPem, chain, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        java.nio.file.Files.copy(pki.serverKey, key, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        TlsCredentials credentials = new TlsCredentials(
                chain, key, pki.caPem, List.of(), TlsCredentials.Revocation.NONE, null, false, Duration.ofMillis(1));
        javax.net.ssl.SSLContext first = credentials.current();

        TestPki renewed = new TestPki(dir, "renewed");
        java.nio.file.Files.copy(renewed.serverPem, chain, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        touch(chain, 10_000);
        Await.until(Duration.ofSeconds(5), "the change seen and refused", () -> {
            credentials.current(); // looks at the files once its 1 ms interval has passed
            return credentials.reloadFailures() >= 1;
        });
        assertThat(credentials.current())
                .as("a new certificate without its key")
                .isSameAs(first);
        assertThat(credentials.reloadFailures())
                .as("refused, at each look while the pair does not match")
                .isPositive();

        java.nio.file.Files.copy(renewed.serverKey, key, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        touch(key, 20_000);
        Await.until(Duration.ofSeconds(5), "the renewed pair loaded", () -> {
            credentials.current();
            return credentials.reloads() == 1;
        });
        javax.net.ssl.SSLContext second = credentials.current();
        assertThat(second).isNotSameAs(first);
        assertThat(credentials.reloads()).isEqualTo(1);

        StoreAccessHandler h = tlsWith(credentials, CertificateIdentity.Check.MATCH);
        EapTlsPeer trustsRenewed = new EapTlsPeer(
                TestPki.clientContext(pki.client("laptop-3"), renewed.ca), "radius.test", 0, "TLSv1.3", 1024, null, 0);
        assertThat(converse(h, "laptop-3", trustsRenewed))
                .as("the renewed server certificate is served")
                .isEqualTo(AccessHandler.ACCEPT);
        var metrics = new io.radiusward.common.management.PrometheusWriter();
        h.writeMetrics(metrics, "1");
        String text = metrics.finish();
        assertThat(text).contains("radiusward_server_eap_tls_reloads_total{server=\"1\",result=\"loaded\"} 1");
        assertThat(MetricsText.sum(text, "radiusward_server_eap_tls_reloads_total", "result=\"failed\""))
                .as("the refused change counted")
                .isPositive();
        assertThat(h.metrics().eapOutcome("tls", "succeeded")).isEqualTo(1);
        assertThat(h.eapTls().notAfterMillis())
                .as("the renewed certificate's expiry, for the alert")
                .isGreaterThan(System.currentTimeMillis());
    }

    private static void touch(Path file, long plusMillis) throws Exception {
        java.nio.file.Files.setLastModifiedTime(
                file, java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis() + plusMillis));
    }

    @Test
    void mismatchedKeysAndMissingRevocationDataAreConfigErrors() {
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new TlsCredentials(
                        pki.serverPem,
                        other.serverKey,
                        pki.caPem,
                        List.of(),
                        TlsCredentials.Revocation.NONE,
                        null,
                        false,
                        Duration.ZERO))
                .hasMessageContaining("is not the key of the certificate");
        org.assertj.core.api.Assertions.assertThatThrownBy(
                        () -> revocation(List.of(), TlsCredentials.Revocation.CRL, null, false))
                .hasMessageContaining("auth.eap.tls.crl");
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new TlsCredentials(
                        pki.serverPem,
                        pki.serverKey,
                        null,
                        List.of(),
                        TlsCredentials.Revocation.OCSP,
                        null,
                        false,
                        Duration.ZERO))
                .hasMessageContaining("auth.eap.tls.ca");
    }

    @Test
    void configurationKeys() {
        Map<String, String> base = Map.of(
                "auth.eap.methods", "tls, peap",
                "auth.eap.tls.certificate", pki.serverPem.toString(),
                "auth.eap.tls.key", pki.serverKey.toString(),
                "auth.eap.tls.ca", pki.caPem.toString());
        EapConfig defaults = EapConfig.from(io.radiusward.common.config.Config.of(base));
        assertThat(defaults.tls().identity()).isEqualTo(CertificateIdentity.Check.MATCH);
        assertThat(defaults.peapBinding()).isEqualTo(Peap.Binding.OPTIONAL);
        assertThat(defaults.peapClientCertificate()).as("as other servers: off").isFalse();

        Map<String, String> custom = new java.util.HashMap<>(base);
        custom.put("auth.eap.tls.identity", "certificate");
        custom.put("auth.eap.peap.crypto.binding", "Required");
        custom.put("auth.eap.tls.revocation", "ocsp");
        custom.put("auth.eap.tls.ocsp.url", "http://127.0.0.1:9/");
        custom.put("auth.eap.tls.reload", "0s");
        custom.put("auth.eap.peap.client.certificate", "true");
        EapConfig set = EapConfig.from(io.radiusward.common.config.Config.of(custom));
        assertThat(set.peapClientCertificate()).isTrue();
        assertThat(set.tls().identity()).isEqualTo(CertificateIdentity.Check.CERTIFICATE);
        assertThat(set.peapBinding()).isEqualTo(Peap.Binding.REQUIRED);
        assertThat(set.outerOptional(EapTls.TYPE)).isTrue();

        for (String[] wrong : new String[][] {
            {"auth.eap.tls.identity", "cn"},
            {"auth.eap.peap.crypto.binding", "maybe"},
            {"auth.eap.tls.revocation", "both"}
        }) {
            Map<String, String> bad = new java.util.HashMap<>(base);
            bad.put(wrong[0], wrong[1]);
            org.assertj.core.api.Assertions.assertThatThrownBy(
                            () -> EapConfig.from(io.radiusward.common.config.Config.of(bad)))
                    .hasMessageContaining(wrong[0]);
        }
        Map<String, String> noCa = new java.util.HashMap<>(base);
        noCa.remove("auth.eap.tls.ca");
        noCa.put("auth.eap.methods", "peap");
        noCa.put("auth.eap.peap.client.certificate", "true");
        org.assertj.core.api.Assertions.assertThatThrownBy(
                        () -> EapConfig.from(io.radiusward.common.config.Config.of(noCa)))
                .hasMessageContaining("auth.eap.peap.client.certificate: needs auth.eap.tls.ca");
    }

    // ---- PEAPv0 / EAP-MSCHAPv2 (ADR 0029) --------------------------------------------------------

    private StoreAccessHandler peap() {
        return peap(Map.of(), Map.of(), Map.of());
    }

    private StoreAccessHandler peap(
            Map<String, Boolean> mschap,
            Map<String, io.radiusward.auth.CredentialVerifier> verifiers,
            Map<String, String> storeVerifiers) {
        return handler(1024, false, 65_536, List.of("peap"), mschap, verifiers, storeVerifiers);
    }

    private EapTlsPeer peapClient(String protocol, PeapPeer peer) throws Exception {
        return new EapTlsPeer(TestPki.clientContext(null, pki.ca), "radius.test", 0, protocol, 1024, peer, 0);
    }

    @Test
    void peapTls13WithAnAnonymousOuterIdentity() throws Exception {
        store.user(
                "alice",
                List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Alice-Pw")))),
                List.of(new AttributeItem("Filter-Id", "=", "staff")));
        PeapPeer peer = new PeapPeer("alice", "Alice-Pw");
        EapTlsPeer client = peapClient("TLSv1.3", peer);
        assertThat(converse(peap(), "anonymous@corp.test", client, Peap.TYPE)).isEqualTo(AccessHandler.ACCEPT);
        assertThat(peer.serverProved)
                .as("the server proved it knew the password (S=)")
                .isTrue();
        assertThat(reply().findAttribute(11)).as("the inner user's reply items").isPositive();
        assertKeys(client, Peap.TYPE);
    }

    @Test
    void aPeerClaimingAHigherVersionFails() throws Exception {
        store.user(
                        "alice",
                        List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Alice-Pw")))),
                        List.of())
                .user("carol", List.of(new AttributeItem("Cleartext-Password", ":=", "Carol-Pw")), List.of());
        tamper = a -> {
            byte[] b = a.clone();
            b[0] |= 1; // PEAPv1, TTLSv1: above the version 0 offered
            return b;
        };
        assertThat(converse(peap(), "anonymous", peapClient("TLSv1.2", new PeapPeer("alice", "Alice-Pw")), Peap.TYPE))
                .as("PEAPv1")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(converse(
                        ttls(Map.of(), Map.of(), Map.of()),
                        "anonymous",
                        ttlsClient("TLSv1.2", new TtlsPeer("carol", "Carol-Pw", false, false)),
                        Ttls.TYPE))
                .as("TTLSv1")
                .isEqualTo(AccessHandler.REJECT);
        tamper = a -> a;
        assertThat(converse(peap(), "anonymous", peapClient("TLSv1.2", new PeapPeer("alice", "Alice-Pw")), Peap.TYPE))
                .as("PEAPv0")
                .isEqualTo(AccessHandler.ACCEPT);
        assertThat(converse(
                        ttls(Map.of(), Map.of(), Map.of()),
                        "anonymous",
                        ttlsClient("TLSv1.2", new TtlsPeer("carol", "Carol-Pw", false, false)),
                        Ttls.TYPE))
                .as("TTLSv0")
                .isEqualTo(AccessHandler.ACCEPT);
    }

    @Test
    void eapTlsIgnoresTheReservedBits() throws Exception {
        tamper = a -> {
            byte[] b = a.clone();
            b[0] |= 0x07; // reserved in EAP-TLS (RFC 5216 §3.1): ignored on receipt
            return b;
        };
        assertThat(converse(
                        handler(1024, false, 65_536),
                        "nas-user",
                        new EapTlsPeer(
                                TestPki.clientContext(pki.client("nas-user"), pki.ca),
                                "radius.test",
                                0,
                                "TLSv1.3",
                                1024,
                                null,
                                0)))
                .isEqualTo(AccessHandler.ACCEPT);
    }

    /**
     * After the handshake, which needs no credential, a peer may close the tunnel and send more in the same message.
     * The closed engine reads none of it: the conversation fails, and the worker goes on with the next request.
     */
    @Test
    void aPeerThatClosesTheTunnelAndSendsMoreFailsWithoutHoldingTheWorker() throws Exception {
        for (String protocol : List.of("TLSv1.3", "TLSv1.2")) {
            for (int type : List.of(Peap.TYPE, Ttls.TYPE)) {
                EapTlsPeer client = type == Peap.TYPE
                        ? peapClient(protocol, new PeapPeer("alice", "Alice-Pw"))
                        : ttlsClient(protocol, new TtlsPeer("carol", "Carol-Pw", false, false));
                boolean[] closed = {false};
                tamper = answer -> {
                    if (closed[0] || !client.established()) {
                        return answer;
                    }
                    closed[0] = true;
                    try {
                        byte[] alert = client.closeNotify();
                        byte[] data = new byte[1 + alert.length + 7]; // no flags, the alert, then seven more bytes
                        System.arraycopy(alert, 0, data, 1, alert.length);
                        java.util.Arrays.fill(data, 1 + alert.length, data.length, (byte) 0x17);
                        return data;
                    } catch (javax.net.ssl.SSLException e) {
                        throw new IllegalStateException(e);
                    }
                };
                StoreAccessHandler h = type == Peap.TYPE ? peap() : ttls(Map.of(), Map.of(), Map.of());
                int code = org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(
                        java.time.Duration.ofSeconds(20), () -> converse(h, "anonymous", client, type));
                assertThat(closed[0])
                        .as("the tunnel was established and closed")
                        .isTrue();
                assertThat(code).as(protocol + ", EAP type " + type).isEqualTo(AccessHandler.REJECT);
                tamper = a -> a;
            }
        }
    }

    /** The answer to a new conversation's TLS Start carrying {@code data}; the code it gets. */
    private int answerTheStartWith(StoreAccessHandler h, byte[] data) {
        assertThat(handle(h, HandlerFixture.identity(1, "alice@corp.test"), null))
                .isEqualTo(AccessHandler.CHALLENGE);
        EapPacket start = EapPacket.from(reply());
        return handle(h, new EapPacket(EapPacket.CODE_RESPONSE, start.identifier(), EapTls.TYPE, data), state());
    }

    /**
     * EAP-TLS framing a peer may get wrong, or send on purpose, before it has shown any credential: each ends the
     * conversation with a reject, and none keeps more than the configured message size.
     */
    @Test
    void malformedTlsFramingIsRejected() throws Exception {
        StoreAccessHandler h = handler(1024, false, 65_536);
        assertThat(answerTheStartWith(h, new byte[] {(byte) 0x80}))
                .as("the length flag without the four bytes of the length")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(answerTheStartWith(h, new byte[] {(byte) 0x80, 0x7F, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 22}))
                .as("a message announced larger than any we take")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(answerTheStartWith(h, new byte[] {0}))
                .as("an acknowledgement where the ClientHello belongs")
                .isEqualTo(AccessHandler.REJECT);
        byte[] truncated = new byte[1 + 5 + 10];
        truncated[1] = 22; // a handshake record of 100 bytes, of which ten are there
        truncated[2] = 3;
        truncated[3] = 3;
        truncated[5] = 100;
        assertThat(answerTheStartWith(h, truncated))
                .as("a TLS record cut short")
                .isEqualTo(AccessHandler.REJECT);

        // fragments without end and without a length: taken up to the largest message, then no further
        byte[] fragment = new byte[1 + 1000];
        fragment[0] = 0x40; // more fragments follow
        int code = answerTheStartWith(h, fragment);
        int fragments = 1;
        while (code == AccessHandler.CHALLENGE && fragments < 200) {
            EapPacket ack = EapPacket.from(reply());
            assertThat(ack.data()).as("an acknowledgement, nothing else").hasSize(1);
            code = handle(h, new EapPacket(EapPacket.CODE_RESPONSE, ack.identifier(), EapTls.TYPE, fragment), state());
            fragments++;
        }
        assertThat(code).isEqualTo(AccessHandler.REJECT);
        assertThat(fragments)
                .as("stopped at the largest message, 65,536 bytes: not kept without bound")
                .isBetween(60, 67);
    }

    /** A TTLS conversation whose peer sends {@code avps} as its first data inside the tunnel; its final code. */
    private int ttlsWith(byte[] avps) throws Exception {
        EapTlsPeer client = new EapTlsPeer(
                TestPki.clientContext(null, pki.ca),
                "radius.test",
                0,
                "TLSv1.3",
                1024,
                in -> in.length == 0 ? avps : null,
                0);
        return converse(ttls(Map.of(), Map.of(), Map.of()), "anonymous", client, Ttls.TYPE);
    }

    /**
     * Inside the TTLS tunnel anyone with no credential at all can send anything: AVPs cut short or longer than the
     * data, credentials without a name, a name without credentials. Each is a reject, none an exception.
     */
    @Test
    void malformedAvpsInsideTheTtlsTunnelAreRejected() throws Exception {
        store.user("carol", List.of(new AttributeItem("Cleartext-Password", ":=", "Carol-Pw")), List.of());
        byte[] name = Ttls.avp(Ietf.USER_NAME, 0, "carol".getBytes(StandardCharsets.UTF_8));
        byte[] password = Ttls.avp(
                Ietf.USER_PASSWORD, 0, java.util.Arrays.copyOf("Carol-Pw".getBytes(StandardCharsets.UTF_8), 16));
        byte[] both = new byte[name.length + password.length];
        System.arraycopy(name, 0, both, 0, name.length);
        System.arraycopy(password, 0, both, name.length, password.length);
        assertThat(ttlsWith(both)).as("the well-formed pair, for comparison").isEqualTo(AccessHandler.ACCEPT);

        assertThat(ttlsWith(new byte[] {0, 0, 0, 1, 0x40, 0, 0, 4}))
                .as("an AVP shorter than its own header")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(ttlsWith(new byte[] {0, 0, 0, 1, 0x40, 0, 0, 100, 'c', 'a', 'r', 'o'}))
                .as("an AVP longer than the data")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(ttlsWith(new byte[] {0, 0, 0, 1, (byte) 0xC0, 0, 0, 9, 0})) // vendor flag, no room for the vendor id
                .as("a vendor AVP without its vendor id")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(ttlsWith(new byte[] {0, 0, 0}))
                .as("less than one AVP header")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(ttlsWith(password)).as("credentials without a User-Name").isEqualTo(AccessHandler.REJECT);
        assertThat(ttlsWith(name)).as("a User-Name without credentials").isEqualTo(AccessHandler.REJECT);
        byte[] truncated = java.util.Arrays.copyOf(both, both.length - 3);
        assertThat(ttlsWith(truncated)).as("the last AVP cut short").isEqualTo(AccessHandler.REJECT);
    }

    /**
     * A PEAP conversation whose peer answers as {@link PeapPeer} would, except where {@code instead} gives another
     * answer for what the server sent inside the tunnel ({@code null}: as usual); its final code.
     */
    private int peapWith(java.util.function.UnaryOperator<byte[]> instead) throws Exception {
        PeapPeer usual = new PeapPeer("alice", "Alice-Pw");
        EapTlsPeer client = new EapTlsPeer(
                TestPki.clientContext(null, pki.ca),
                "radius.test",
                0,
                "TLSv1.3",
                1024,
                in -> {
                    byte[] other = in.length == 0 ? null : instead.apply(in);
                    return other != null ? other : usual.apply(in);
                },
                0);
        return converse(peap(), "anonymous", client, Peap.TYPE);
    }

    /** Inside the PEAP tunnel: identities, inner types and result TLVs a peer has no business sending. */
    @Test
    void malformedInnerEapInsideThePeapTunnelIsRejected() throws Exception {
        store.user(
                "alice",
                List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Alice-Pw")))),
                List.of());
        assertThat(peapWith(in -> null)).as("the usual peer, for comparison").isEqualTo(AccessHandler.ACCEPT);

        assertThat(peapWith(in -> in[0] == EapPacket.TYPE_IDENTITY ? new byte[] {EapPacket.TYPE_IDENTITY} : null))
                .as("an empty identity")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(peapWith(in -> in[0] == EapPacket.TYPE_IDENTITY ? new byte[] {99, 1, 2, 3} : null))
                .as("another type where the identity is asked")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(peapWith(in -> in[0] == EapPacket.TYPE_IDENTITY ? new byte[0] : null))
                .as("nothing at all")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(peapWith(in -> (in[0] & 0xFF) == Peap.MS_CHAP_V2 ? new byte[] {99, 0} : null))
                .as("an inner type nobody offered")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(peapWith(in -> (in[0] & 0xFF) == Peap.MS_CHAP_V2 && in[1] == 1
                        ? new byte[] {(byte) Peap.MS_CHAP_V2, 2, in[2], 0, 6, 49}
                        : null))
                .as("an MS-CHAPv2 response too short to hold one")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(peapWith(in -> {
                    EapPacket tlv = EapPacket.parse(in);
                    if (tlv == null || tlv.code() != EapPacket.CODE_REQUEST || tlv.type() != Peap.TLV) {
                        return null;
                    }
                    byte[] failure = java.util.Arrays.copyOf(in, 11);
                    failure[0] = EapPacket.CODE_RESPONSE;
                    failure[3] = 11;
                    failure[10] = 2; // Result TLV: failure
                    return failure;
                }))
                .as("the peer answers our success with a failure result")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(peapWith(in -> {
                    EapPacket tlv = EapPacket.parse(in);
                    if (tlv == null || tlv.code() != EapPacket.CODE_REQUEST || tlv.type() != Peap.TLV) {
                        return null;
                    }
                    return new byte[] {EapPacket.CODE_RESPONSE, in[1], 0, 7, (byte) Peap.TLV, (byte) 0x80, 3
                    }; // a TLV cut short
                }))
                .as("a result TLV cut short")
                .isEqualTo(AccessHandler.REJECT);
    }

    @Test
    void peapMayRequireAClientCertificate() throws Exception {
        store.user(
                "alice",
                List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Alice-Pw")))),
                List.of());
        peapCertificate = true;
        StoreAccessHandler h = peap();
        assertThat(converse(h, "anonymous", peapClient("TLSv1.3", new PeapPeer("alice", "Alice-Pw")), Peap.TYPE))
                .as("no client certificate")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(converse(
                        h,
                        "anonymous",
                        new EapTlsPeer(
                                TestPki.clientContext(other.client("laptop-7"), pki.ca),
                                "radius.test",
                                0,
                                "TLSv1.3",
                                1024,
                                new PeapPeer("alice", "Alice-Pw"),
                                0),
                        Peap.TYPE))
                .as("a certificate of another CA")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(converse(
                        h,
                        "anonymous",
                        new EapTlsPeer(
                                TestPki.clientContext(pki.client("laptop-7"), pki.ca),
                                "radius.test",
                                0,
                                "TLSv1.3",
                                1024,
                                new PeapPeer("alice", "Alice-Pw"),
                                0),
                        Peap.TYPE))
                .as("a certificate of auth.eap.tls.ca, then the inner method as usual")
                .isEqualTo(AccessHandler.ACCEPT);
        assertThat(converse(
                        h,
                        "anonymous",
                        new EapTlsPeer(
                                TestPki.clientContext(pki.client("laptop-7"), pki.ca),
                                "radius.test",
                                0,
                                "TLSv1.3",
                                1024,
                                new PeapPeer("alice", "wrong"),
                                0),
                        Peap.TYPE))
                .as("the certificate does not replace the password")
                .isEqualTo(AccessHandler.REJECT);
        peapCertificate = false;
    }

    @Test
    void peapCryptoBindingRequiredOrBroken() throws Exception {
        store.user(
                "alice",
                List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Alice-Pw")))),
                List.of());
        binding = Peap.Binding.REQUIRED;
        assertThat(converse(peap(), "anonymous", peapClient("TLSv1.3", new PeapPeer("alice", "Alice-Pw")), Peap.TYPE))
                .as("required, but the peer does not answer the Crypto-Binding TLV")
                .isEqualTo(AccessHandler.REJECT);
        binding = Peap.Binding.OPTIONAL;
        PeapPeer broken = new PeapPeer("alice", "Alice-Pw");
        broken.echoBinding = true;
        assertThat(converse(peap(), "anonymous", peapClient("TLSv1.2", broken), Peap.TYPE))
                .as("a Crypto-Binding TLV that does not verify fails even when optional")
                .isEqualTo(AccessHandler.REJECT);
        binding = Peap.Binding.OFF;
        PeapPeer plain = new PeapPeer("alice", "Alice-Pw");
        plain.echoBinding = true;
        EapTlsPeer client = peapClient("TLSv1.2", plain);
        assertThat(converse(peap(), "anonymous", client, Peap.TYPE))
                .as("off: none sent, the tunnel's keys")
                .isEqualTo(AccessHandler.ACCEPT);
        assertKeys(client, Peap.TYPE);
    }

    @Test
    void resumedTunnelsSkipTheInnerMethodButAreAuthorizedAgain() throws Exception {
        cacheTtl = Duration.ZERO; // the store's change is seen at once, not after auth.cache.ttl
        for (String protocol : new String[] {"TLSv1.2", "TLSv1.3"}) {
            store.user(
                    "alice",
                    List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Alice-Pw")))),
                    List.of(new AttributeItem("Filter-Id", "=", "staff")));
            StoreAccessHandler h = peap();
            javax.net.ssl.SSLContext laptop = TestPki.clientContext(null, pki.ca);
            assertThat(converse(
                            h,
                            "anonymous",
                            new EapTlsPeer(
                                    laptop, "radius.test", 0, protocol, 1024, new PeapPeer("alice", "Alice-Pw"), 0),
                            Peap.TYPE))
                    .isEqualTo(AccessHandler.ACCEPT);

            PeapPeer forgetful = new PeapPeer("alice", "not-asked");
            EapTlsPeer resumed = new EapTlsPeer(laptop, "radius.test", 0, protocol, 1024, forgetful, 0);
            assertThat(converse(h, "anonymous", resumed, Peap.TYPE))
                    .as(protocol + ": the resumed session's user, no inner method")
                    .isEqualTo(AccessHandler.ACCEPT);
            assertThat(forgetful.challengeHash).as("no MS-CHAPv2 exchange").isNull();
            assertThat(reply().findAttribute(11)).as("alice's reply items").isPositive();
            assertKeys(resumed, Peap.TYPE);

            store.user("alice", List.of(new AttributeItem("Auth-Type", ":=", "Reject")), List.of());
            assertThat(converse(
                            h,
                            "anonymous",
                            new EapTlsPeer(laptop, "radius.test", 0, protocol, 1024, forgetful, 0),
                            Peap.TYPE))
                    .as("disabled since: the resumed session's user is authorized again")
                    .isEqualTo(AccessHandler.REJECT);
        }
    }

    @Test
    void eapTlsResumesAndAFailedSessionDoesNot() throws Exception {
        StoreAccessHandler h = handler(1024, false, 65_536);
        for (String protocol : new String[] {"TLSv1.2", "TLSv1.3"}) {
            javax.net.ssl.SSLContext device = TestPki.clientContext(pki.client("laptop-5"), pki.ca);
            assertThat(converse(h, "laptop-5", new EapTlsPeer(device, "radius.test", 0, protocol, 1024, null, 0)))
                    .isEqualTo(AccessHandler.ACCEPT);
            EapTlsPeer again = new EapTlsPeer(device, "radius.test", 0, protocol, 1024, null, 0);
            assertThat(converse(h, "laptop-5", again)).isEqualTo(AccessHandler.ACCEPT);
            assertKeys(again);
        }
        var metrics = new io.radiusward.common.management.PrometheusWriter();
        h.writeMetrics(metrics, "1");
        assertThat(metrics.finish()).contains("radiusward_server_eap_tls_resumptions_total{server=\"1\"} 2");
    }

    @Test
    void peapTls12WithACleartextPassword() throws Exception {
        store.user("bob", List.of(new AttributeItem("Cleartext-Password", ":=", "Bob-Pw")), List.of());
        PeapPeer peer = new PeapPeer("bob", "Bob-Pw");
        EapTlsPeer client = peapClient("TLSv1.2", peer);
        assertThat(converse(peap(Map.of("main", true), Map.of(), Map.of()), "anonymous", client, Peap.TYPE))
                .isEqualTo(AccessHandler.ACCEPT);
        assertKeys(client, Peap.TYPE);
    }

    @Test
    void peapRejectsWrongPasswordsAndUnknownUsers() throws Exception {
        store.user(
                        "alice",
                        List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Alice-Pw")))),
                        List.of())
                .user(
                        "blocked",
                        List.of(
                                new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("pw"))),
                                new AttributeItem("Auth-Type", ":=", "Reject")),
                        List.of());
        PeapPeer wrong = new PeapPeer("alice", "wrong");
        assertThat(converse(peap(), "anonymous", peapClient("TLSv1.3", wrong), Peap.TYPE))
                .isEqualTo(AccessHandler.REJECT);
        assertThat(wrong.failureSeen)
                .as("an MS-CHAPv2 Failure inside the tunnel first")
                .isTrue();
        assertThat(context.reason()).as("recorded rounds before the reject").isEqualTo("wrong password");
        assertThat(EapPacket.from(reply()).code()).isEqualTo(EapPacket.CODE_FAILURE);
        assertThat(converse(peap(), "anonymous", peapClient("TLSv1.2", new PeapPeer("nobody", "x")), Peap.TYPE))
                .isEqualTo(AccessHandler.REJECT);
        assertThat(context.reason()).startsWith("user not in any store");
        assertThat(converse(peap(), "anonymous", peapClient("TLSv1.3", new PeapPeer("blocked", "pw")), Peap.TYPE))
                .as("Auth-Type := Reject of the inner user")
                .isEqualTo(AccessHandler.REJECT);
    }

    @Test
    void aDeviceThatStopsAfterAWrongPasswordIsLoggedWithThat(@TempDir Path logs) throws Exception {
        store.user(
                "alice",
                List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Alice-Pw")))),
                List.of());
        PeapPeer wrong = new PeapPeer("alice", "wrong");
        EapTlsPeer client = peapClient("TLSv1.3", wrong);
        long[] now = {1_000_000};
        StoreAccessHandler h = new StoreAccessHandler(peapStores(), HandlerFixture.DICTIONARY, () -> now[0]);
        try (AuthLog log =
                AuthLog.from(io.radiusward.common.config.Config.of(Map.of("auth.log.dir", logs.toString())))) {
            context.authLog(log);
            int code = handle(h, HandlerFixture.identity(1, "anonymous"), null);
            while (code == AccessHandler.CHALLENGE && !"wrong password".equals(context.reason())) {
                EapPacket request = EapPacket.from(reply());
                code = handle(
                        h,
                        new EapPacket(
                                EapPacket.CODE_RESPONSE,
                                request.identifier(),
                                Peap.TYPE,
                                client.answer(request.data())),
                        state());
            }
            assertThat(code).as("the Failure on its way to the device").isEqualTo(AccessHandler.CHALLENGE);
            now[0] += 60_000; // and the device never answers it
            handle(h, HandlerFixture.identity(1, "another"), null);
            io.radiusward.testing.Await.until(Duration.ofSeconds(5), "logged", () -> log.written() == 1);
            try (var files = java.nio.file.Files.list(logs)) {
                assertThat(java.nio.file.Files.readString(files.findFirst().orElseThrow()))
                        .contains("\"reason\":\"wrong password\"")
                        .doesNotContain("abandoned");
            }
        } finally {
            context.authLog(null);
        }
    }

    @Test
    void peapWithACredentialVerifierAndItsOutage() throws Exception {
        HandlerFixture.FakeVerifier ad = new HandlerFixture.FakeVerifier();
        store.user("User", List.of(), List.of());
        StoreAccessHandler h = peap(Map.of(), Map.of("ad", ad), Map.of("main", "ad"));
        PeapPeer peer = new PeapPeer("User", "clientPass");
        assertThat(converse(h, "anonymous", peapClient("TLSv1.3", peer), Peap.TYPE))
                .isEqualTo(AccessHandler.ACCEPT);
        assertThat(peer.serverProved).as("S= from the verifier's session key").isTrue();

        ad.down = true;
        PeapPeer again = new PeapPeer("User", "clientPass");
        assertThat(converse(h, "anonymous", peapClient("TLSv1.2", again), Peap.TYPE))
                .as("the verifier cannot answer: no answer")
                .isEqualTo(AccessHandler.DROP);
        ad.down = false;
        int code = handle(h, lastResponse, lastState); // the NAS retransmits the same request
        assertThat(code).as("the conversation waited for the retransmission").isEqualTo(AccessHandler.CHALLENGE);
    }

    /** Hex of a byte array, upper case, as NT-Password is stored. */
    static final class HexFormatHolder {
        static String hex(byte[] b) {
            return java.util.HexFormat.of().formatHex(b).toUpperCase(java.util.Locale.ROOT);
        }
    }

    // ---- EAP-TTLS (ADR 0030) ------------------------------------------------------------------------

    private StoreAccessHandler ttls(
            Map<String, Boolean> mschap,
            Map<String, io.radiusward.auth.CredentialVerifier> verifiers,
            Map<String, String> storeVerifiers) {
        return handler(1024, false, 65_536, List.of("ttls"), mschap, verifiers, storeVerifiers);
    }

    private EapTlsPeer ttlsClient(String protocol, TtlsPeer peer) throws Exception {
        EapTlsPeer client =
                new EapTlsPeer(TestPki.clientContext(null, pki.ca), "radius.test", 0, protocol, 1024, peer, 0);
        peer.client = client;
        return client;
    }

    @Test
    void ttlsPapWithStoredPasswords() throws Exception {
        store.user(
                        "carol",
                        List.of(new AttributeItem("Cleartext-Password", ":=", "Carol-Pw")),
                        List.of(new AttributeItem("Filter-Id", "=", "guest")))
                .user(
                        "dave",
                        List.of(new AttributeItem(
                                "Crypt-Password",
                                ":=",
                                ShaCrypt.crypt("Dave-Pw".getBytes(StandardCharsets.UTF_8), "$6$rounds=1000$salt"))),
                        List.of());
        for (String protocol : List.of("TLSv1.2", "TLSv1.3")) {
            EapTlsPeer client = ttlsClient(protocol, new TtlsPeer("carol", "Carol-Pw", false, false));
            assertThat(converse(ttls(Map.of(), Map.of(), Map.of()), "anonymous", client, Ttls.TYPE))
                    .as(protocol)
                    .isEqualTo(AccessHandler.ACCEPT);
            assertThat(reply().findAttribute(11))
                    .as("the inner user's reply items")
                    .isPositive();
            assertKeys(client, Ttls.TYPE);
        }
        assertThat(converse(
                        ttls(Map.of(), Map.of(), Map.of()),
                        "anonymous",
                        ttlsClient("TLSv1.3", new TtlsPeer("dave", "Dave-Pw", false, false)),
                        Ttls.TYPE))
                .as("a SHA-crypt hash")
                .isEqualTo(AccessHandler.ACCEPT);
        assertThat(converse(
                        ttls(Map.of(), Map.of(), Map.of()),
                        "anonymous",
                        ttlsClient("TLSv1.2", new TtlsPeer("dave", "wrong", false, false)),
                        Ttls.TYPE))
                .isEqualTo(AccessHandler.REJECT);
        assertThat(EapPacket.from(reply()).code()).isEqualTo(EapPacket.CODE_FAILURE);
    }

    @Test
    void insideTheTunnelTheLogGetsTheInnerUsersStoreAndTheSameReasonsAsOutside() throws Exception {
        store.user("carol", List.of(new AttributeItem("Cleartext-Password", ":=", "Carol-Pw")), List.of())
                .user(
                        "dave",
                        List.of(new AttributeItem(
                                "Crypt-Password",
                                ":=",
                                ShaCrypt.crypt("Dave-Pw".getBytes(StandardCharsets.UTF_8), "$6$rounds=1000$salt"))),
                        List.of());
        assertThat(converse(
                        ttls(Map.of(), Map.of(), Map.of()),
                        "anonymous",
                        ttlsClient("TLSv1.3", new TtlsPeer("carol", "Carol-Pw", false, false)),
                        Ttls.TYPE))
                .isEqualTo(AccessHandler.ACCEPT);
        assertThat(context.found().store()).as("the inner user's store").isEqualTo("main");
        assertThat(context.found().user().userName()).isEqualTo("carol");

        assertThat(converse(
                        ttls(Map.of(), Map.of(), Map.of()),
                        "anonymous",
                        ttlsClient("TLSv1.3", new TtlsPeer("carol", "nope", false, false)),
                        Ttls.TYPE))
                .isEqualTo(AccessHandler.REJECT);
        assertThat(context.reason()).as("TTLS/PAP").isEqualTo("wrong password");

        assertThat(converse(
                        ttls(Map.of(), Map.of(), Map.of()),
                        "anonymous",
                        ttlsClient("TLSv1.3", new TtlsPeer("dave", "Dave-Pw", true, false)),
                        Ttls.TYPE))
                .isEqualTo(AccessHandler.REJECT);
        assertThat(context.reason())
                .as("TTLS/MS-CHAPv2 for a user with only a crypt hash: as outside the tunnel, not a wrong password")
                .isEqualTo(MsChapAuthenticator.NO_NT_HASH);
        assertThat(context.method()).isEqualTo("EAP-TTLS");
    }

    @Test
    void ttlsMsChapV2WithTheImplicitChallenge() throws Exception {
        store.user(
                "erin",
                List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Erin-Pw")))),
                List.of());
        TtlsPeer peer = new TtlsPeer("erin", "Erin-Pw", true, false);
        EapTlsPeer client = ttlsClient("TLSv1.3", peer);
        assertThat(converse(ttls(Map.of(), Map.of(), Map.of()), "anonymous", client, Ttls.TYPE))
                .isEqualTo(AccessHandler.ACCEPT);
        assertThat(peer.serverProved).as("MS-CHAP2-Success with the right S=").isTrue();
        assertKeys(client, Ttls.TYPE);

        TtlsPeer relayed = new TtlsPeer("erin", "Erin-Pw", true, true);
        assertThat(converse(ttls(Map.of(), Map.of(), Map.of()), "anonymous", ttlsClient("TLSv1.2", relayed), Ttls.TYPE))
                .as("a challenge not derived from this tunnel")
                .isEqualTo(AccessHandler.REJECT);
        TtlsPeer wrong = new TtlsPeer("erin", "nope", true, false);
        assertThat(converse(ttls(Map.of(), Map.of(), Map.of()), "anonymous", ttlsClient("TLSv1.2", wrong), Ttls.TYPE))
                .isEqualTo(AccessHandler.REJECT);
    }

    @Test
    void ttlsPapThroughAVerifierAndItsOutage() throws Exception {
        HandlerFixture.FakeVerifier ad = new HandlerFixture.FakeVerifier();
        store.user("User", List.of(), List.of());
        StoreAccessHandler h = ttls(Map.of(), Map.of("ad", ad), Map.of("main", "ad"));
        assertThat(converse(
                        h,
                        "anonymous",
                        ttlsClient("TLSv1.3", new TtlsPeer("User", "clientPass", false, false)),
                        Ttls.TYPE))
                .as("PAP against a directory, e.g. LDAP bind or Netlogon")
                .isEqualTo(AccessHandler.ACCEPT);
        ad.down = true;
        assertThat(converse(
                        h,
                        "anonymous",
                        ttlsClient("TLSv1.2", new TtlsPeer("User", "clientPass", false, false)),
                        Ttls.TYPE))
                .isEqualTo(AccessHandler.DROP);
        ad.down = false;
        assertThat(handle(h, lastResponse, lastState))
                .as("the retransmission repeats the check")
                .isEqualTo(AccessHandler.ACCEPT);
    }

    @Test
    void peapGtcDuringAStoreOutage() throws Exception {
        store.user("frank", List.of(new AttributeItem("Cleartext-Password", ":=", "Frank-Pw")), List.of());
        StoreAccessHandler h = peapWith(List.of(Peap.MS_CHAP_V2, Peap.GTC), Map.of(), Map.of());
        assertThat(converse(
                        h,
                        "anonymous",
                        peapClient("TLSv1.3", new PeapPeer("frank", "Frank-Pw", Peap.GTC, null)),
                        Peap.TYPE))
                .isEqualTo(AccessHandler.ACCEPT);

        // the outer identity is cached by now; the inner user is not
        store.user("gail", List.of(new AttributeItem("Cleartext-Password", ":=", "Gail-Pw")), List.of());
        store.down = true;
        assertThat(converse(
                        h,
                        "anonymous",
                        peapClient("TLSv1.2", new PeapPeer("gail", "Gail-Pw", Peap.GTC, null)),
                        Peap.TYPE))
                .as("the store cannot answer: no answer")
                .isEqualTo(AccessHandler.DROP);
        store.down = false;
        assertThat(handle(h, lastResponse, lastState))
                .as("the retransmission repeats the GTC check, which goes on to the tunnel's result")
                .isEqualTo(AccessHandler.CHALLENGE);
    }

    private EapTlsPeer teapClient(String protocol, TeapPeer peer) throws Exception {
        EapTlsPeer client =
                new EapTlsPeer(TestPki.clientContext(null, pki.ca), "radius.test", 0, protocol, 1024, peer, 0);
        peer.client = client;
        return client;
    }

    /** MS-MPPE-Recv-Key and MS-MPPE-Send-Key from TEAP's MSK, as the peer derived it from the last S-IMCK. */
    private void assertTeapKeys(TeapPeer peer) throws Exception {
        assertThat(peer.serverBindingValid).as("the server's Compound MAC").isTrue();
        assertThat(mppe(17)).isEqualTo(Arrays.copyOfRange(peer.msk, 0, 32));
        assertThat(mppe(16)).isEqualTo(Arrays.copyOfRange(peer.msk, 32, 64));
    }

    @Test
    void teapBasicPasswordAuthDuringAStoreOutage() throws Exception {
        teapInner = List.of(Teap.BASIC);
        store.user("frank", List.of(new AttributeItem("Cleartext-Password", ":=", "Frank-Pw")), List.of());
        StoreAccessHandler h = handler(1024, false, 65_536, List.of("teap"), Map.of(), Map.of(), Map.of());
        TeapPeer first = new TeapPeer("frank", "Frank-Pw");
        assertThat(converse(h, "anonymous", teapClient("TLSv1.3", first), Teap.TYPE))
                .isEqualTo(AccessHandler.ACCEPT);
        assertTeapKeys(first);

        // the outer identity is cached by now; the inner user is not
        store.user("gail", List.of(new AttributeItem("Cleartext-Password", ":=", "Gail-Pw")), List.of());
        store.down = true;
        TeapPeer peer = new TeapPeer("gail", "Gail-Pw");
        EapTlsPeer client = teapClient("TLSv1.2", peer);
        assertThat(converse(h, "anonymous", client, Teap.TYPE))
                .as("the store cannot answer: no answer")
                .isEqualTo(AccessHandler.DROP);
        assertThat(peer.basicAnswers)
                .as("dropped at the Basic-Password-Auth check, not before")
                .isEqualTo(1);
        assertThat(handle(h, lastResponse, lastState))
                .as("still down: the retransmission waits too")
                .isEqualTo(AccessHandler.DROP);
        assertThat(peer.bindings).isZero();
        store.down = false;
        int code = handle(h, lastResponse, lastState);
        assertThat(code)
                .as("the retransmission repeats the Basic-Password-Auth check, which goes on to the crypto-binding")
                .isEqualTo(AccessHandler.CHALLENGE);
        assertThat(proceed(h, client, Teap.TYPE, code)).isEqualTo(AccessHandler.ACCEPT);
        assertThat(peer.bindings).isEqualTo(1);
        assertThat(peer.basicAnswers).as("the peer was not asked again").isEqualTo(1);
        assertTeapKeys(peer);
    }

    @Test
    void ttlsChapWithTheImplicitChallengeAndAStoreOutage() throws Exception {
        chap = Map.of("main", true);
        store.user("gina", List.of(new AttributeItem("Cleartext-Password", ":=", "Gina-Pw")), List.of());
        TtlsPeer peer = new TtlsPeer("gina", "Gina-Pw", false, false);
        peer.chap = true;
        EapTlsPeer client = ttlsClient("TLSv1.3", peer);
        assertThat(converse(ttls(Map.of(), Map.of(), Map.of()), "anonymous", client, Ttls.TYPE))
                .isEqualTo(AccessHandler.ACCEPT);
        assertKeys(client, Ttls.TYPE);
        TtlsPeer wrong = new TtlsPeer("gina", "nope", false, false);
        wrong.chap = true;
        assertThat(converse(ttls(Map.of(), Map.of(), Map.of()), "anonymous", ttlsClient("TLSv1.2", wrong), Ttls.TYPE))
                .isEqualTo(AccessHandler.REJECT);

        // the outer identity is cached by now; the inner user is not
        store.user("hank", List.of(new AttributeItem("Cleartext-Password", ":=", "Hank-Pw")), List.of());
        store.down = true;
        StoreAccessHandler h = ttls(Map.of(), Map.of(), Map.of());
        TtlsPeer during = new TtlsPeer("hank", "Hank-Pw", false, false);
        during.chap = true;
        assertThat(converse(h, "anonymous", ttlsClient("TLSv1.2", during), Ttls.TYPE))
                .as("the store cannot answer: no answer")
                .isEqualTo(AccessHandler.DROP);
        store.down = false;
        assertThat(handle(h, lastResponse, lastState))
                .as("the retransmission repeats the CHAP check")
                .isEqualTo(AccessHandler.ACCEPT);
    }

    @Test
    void ttlsInnerChapNeedsAStoreThatAllowsItAndACleartextPassword() throws Exception {
        store.user("gina", List.of(new AttributeItem("Cleartext-Password", ":=", "Gina-Pw")), List.of())
                .user("kim", List.of(new AttributeItem("Crypt-Password", ":=", "$6$salt$x")), List.of())
                .user("guest", List.of(new AttributeItem("Auth-Type", ":=", "Accept")), List.of());
        TtlsPeer notAllowed = new TtlsPeer("gina", "Gina-Pw", false, false);
        notAllowed.chap = true;
        assertThat(converse(
                        ttls(Map.of(), Map.of(), Map.of()), "anonymous", ttlsClient("TLSv1.3", notAllowed), Ttls.TYPE))
                .as("the store does not allow CHAP (auth.store.main.chap)")
                .isEqualTo(AccessHandler.REJECT);

        chap = Map.of("main", true);
        TtlsPeer hashed = new TtlsPeer("kim", "x", false, false);
        hashed.chap = true;
        assertThat(converse(ttls(Map.of(), Map.of(), Map.of()), "anonymous", ttlsClient("TLSv1.2", hashed), Ttls.TYPE))
                .as("no cleartext password to compute CHAP with")
                .isEqualTo(AccessHandler.REJECT);

        TtlsPeer guest = new TtlsPeer("guest", "anything", false, false);
        guest.chap = true;
        assertThat(converse(ttls(Map.of(), Map.of(), Map.of()), "anonymous", ttlsClient("TLSv1.3", guest), Ttls.TYPE))
                .as("Auth-Type := Accept: no credential checked")
                .isEqualTo(AccessHandler.ACCEPT);
    }

    @Test
    void ttlsInnerPapForAnUnknownUserAndForAuthTypeAccept() throws Exception {
        store.user("guest", List.of(new AttributeItem("Auth-Type", ":=", "Accept")), List.of());
        assertThat(converse(
                        ttls(Map.of(), Map.of(), Map.of()),
                        "anonymous",
                        ttlsClient("TLSv1.3", new TtlsPeer("guest", "anything", false, false)),
                        Ttls.TYPE))
                .isEqualTo(AccessHandler.ACCEPT);
        assertThat(converse(
                        ttls(Map.of(), Map.of(), Map.of()),
                        "anonymous",
                        ttlsClient("TLSv1.2", new TtlsPeer("nobody", "x", false, false)),
                        Ttls.TYPE))
                .as("an inner user no store knows")
                .isEqualTo(AccessHandler.REJECT);
    }

    @Test
    void ttlsMsChapV2DuringAStoreOutage() throws Exception {
        store.user(
                "erin",
                List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Erin-Pw")))),
                List.of());
        store.user("carol", List.of(new AttributeItem("Cleartext-Password", ":=", "Carol-Pw")), List.of());
        StoreAccessHandler h = ttls(Map.of(), Map.of(), Map.of());
        assertThat(converse(
                        h,
                        "anonymous",
                        ttlsClient("TLSv1.2", new TtlsPeer("carol", "Carol-Pw", false, false)),
                        Ttls.TYPE))
                .as("caches the outer identity")
                .isEqualTo(AccessHandler.ACCEPT);
        store.down = true;
        TtlsPeer peer = new TtlsPeer("erin", "Erin-Pw", true, false);
        assertThat(converse(h, "anonymous", ttlsClient("TLSv1.3", peer), Ttls.TYPE))
                .isEqualTo(AccessHandler.DROP);
        store.down = false;
        assertThat(handle(h, lastResponse, lastState))
                .as("the retransmission repeats the check; MS-CHAP2-Success follows")
                .isEqualTo(AccessHandler.CHALLENGE);
    }

    @Test
    void ttlsMsChapV1WithTheImplicitChallengeAndAStoreOutage() throws Exception {
        store.user(
                "ivan",
                List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Ivan-Pw")))),
                List.of());
        StoreAccessHandler h = ttls(Map.of(), Map.of(), Map.of());
        TtlsPeer peer = new TtlsPeer("ivan", "Ivan-Pw", false, false);
        peer.msChapV1 = true;
        EapTlsPeer client = ttlsClient("TLSv1.3", peer);
        assertThat(converse(h, "anonymous", client, Ttls.TYPE))
                .as("MS-CHAPv1 succeeds at once")
                .isEqualTo(AccessHandler.ACCEPT);
        assertKeys(client, Ttls.TYPE);
        TtlsPeer wrong = new TtlsPeer("ivan", "nope", false, false);
        wrong.msChapV1 = true;
        assertThat(converse(h, "anonymous", ttlsClient("TLSv1.2", wrong), Ttls.TYPE))
                .isEqualTo(AccessHandler.REJECT);

        // the outer identity is cached by now; the inner user is not
        store.user(
                "jade",
                List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Jade-Pw")))),
                List.of());
        store.down = true;
        TtlsPeer during = new TtlsPeer("jade", "Jade-Pw", false, false);
        during.msChapV1 = true;
        assertThat(converse(h, "anonymous", ttlsClient("TLSv1.2", during), Ttls.TYPE))
                .as("the store cannot answer: no answer")
                .isEqualTo(AccessHandler.DROP);
        store.down = false;
        assertThat(handle(h, lastResponse, lastState))
                .as("the retransmission repeats the MS-CHAPv1 check")
                .isEqualTo(AccessHandler.ACCEPT);
    }

    @Test
    void ttlsFailsOnAMandatoryAvpItDoesNotKnow() throws Exception {
        store.user("carol", List.of(new AttributeItem("Cleartext-Password", ":=", "Carol-Pw")), List.of());
        TtlsPeer peer = new TtlsPeer("carol", "Carol-Pw", false, false);
        ByteBuffer avp = ByteBuffer.allocate(12);
        avp.putInt(4242)
                .put((byte) Ttls.FLAG_MANDATORY)
                .put(new byte[] {0, 0, 12})
                .putInt(7);
        peer.extraAvp = avp.array();
        assertThat(converse(ttls(Map.of(), Map.of(), Map.of()), "anonymous", ttlsClient("TLSv1.3", peer), Ttls.TYPE))
                .as("RFC 5281 §10.1")
                .isEqualTo(AccessHandler.REJECT);

        TtlsPeer optional = new TtlsPeer("carol", "Carol-Pw", false, false);
        ByteBuffer ignored = ByteBuffer.allocate(12);
        ignored.putInt(4242).put((byte) 0).put(new byte[] {0, 0, 12}).putInt(7);
        optional.extraAvp = ignored.array();
        assertThat(converse(
                        ttls(Map.of(), Map.of(), Map.of()), "anonymous", ttlsClient("TLSv1.2", optional), Ttls.TYPE))
                .as("an AVP that is not mandatory is skipped")
                .isEqualTo(AccessHandler.ACCEPT);
    }

    // ---- PEAP with inner EAP-GTC and EAP-TLS (ADR 0031) -----------------------------------------------

    private StoreAccessHandler peapWith(
            List<Integer> inner,
            Map<String, io.radiusward.auth.CredentialVerifier> verifiers,
            Map<String, String> storeVerifiers) {
        return handler(1024, false, 65_536, List.of("peap"), Map.of(), verifiers, storeVerifiers, inner);
    }

    @Test
    void peapGtcChosenByNakAndCheckedLikePap() throws Exception {
        store.user(
                "frank",
                List.of(new AttributeItem(
                        "Crypt-Password",
                        ":=",
                        ShaCrypt.crypt("Frank-Pw".getBytes(StandardCharsets.UTF_8), "$6$rounds=1000$s"))),
                List.of(new AttributeItem("Filter-Id", "=", "otp")));
        StoreAccessHandler h = peapWith(List.of(Peap.MS_CHAP_V2, Peap.GTC), Map.of(), Map.of());
        PeapPeer peer = new PeapPeer("frank", "Frank-Pw", Peap.GTC, null);
        EapTlsPeer client = peapClient("TLSv1.3", peer);
        assertThat(converse(h, "anonymous", client, Peap.TYPE)).isEqualTo(AccessHandler.ACCEPT);
        assertThat(reply().findAttribute(11)).isPositive();
        assertKeys(client, Peap.TYPE);
        assertThat(converse(
                        h,
                        "anonymous",
                        peapClient("TLSv1.2", new PeapPeer("frank", "nope", Peap.GTC, null)),
                        Peap.TYPE))
                .isEqualTo(AccessHandler.REJECT);
        assertThat(converse(
                        peapWith(List.of(Peap.MS_CHAP_V2), Map.of(), Map.of()),
                        "anonymous",
                        peapClient("TLSv1.3", new PeapPeer("frank", "Frank-Pw", Peap.GTC, null)),
                        Peap.TYPE))
                .as("GTC is not offered: the Nak finds nothing")
                .isEqualTo(AccessHandler.REJECT);
    }

    @Test
    void peapGtcAgainstAPapOnlyDirectory() throws Exception {
        HandlerFixture.FakeVerifier ldap = new HandlerFixture.FakeVerifier();
        store.user("User", List.of(), List.of());
        StoreAccessHandler h = peapWith(List.of(Peap.GTC), Map.of("ldap", ldap), Map.of("main", "ldap"));
        assertThat(converse(
                        h,
                        "anonymous",
                        peapClient("TLSv1.3", new PeapPeer("User", "clientPass", Peap.GTC, null)),
                        Peap.TYPE))
                .as("no NT hash needed: the directory checks the password")
                .isEqualTo(AccessHandler.ACCEPT);
    }

    @Test
    void peapWithAClientCertificateInside() throws Exception {
        StoreAccessHandler h = peapWith(List.of(EapTls.TYPE), Map.of(), Map.of());
        EapTlsPeer inner = new EapTlsPeer(
                TestPki.clientContext(pki.client("laptop-9"), pki.ca), "radius.test", 0, "TLSv1.2", 1024, null, 0);
        EapTlsPeer outer = peapClient("TLSv1.3", new PeapPeer("laptop-9", null, EapTls.TYPE, inner));
        assertThat(converse(h, "anonymous", outer, Peap.TYPE))
                .as("a valid inner certificate, the user in no store")
                .isEqualTo(AccessHandler.ACCEPT);
        assertKeys(outer, Peap.TYPE);

        EapTlsPeer stranger = new EapTlsPeer(
                TestPki.clientContext(other.client("x"), pki.ca), "radius.test", 0, "TLSv1.3", 1024, null, 0);
        assertThat(converse(
                        h,
                        "anonymous",
                        peapClient("TLSv1.2", new PeapPeer("x", null, EapTls.TYPE, stranger)),
                        Peap.TYPE))
                .isEqualTo(AccessHandler.REJECT);
        assertThat(context.reason()).as("of the inner EAP-TLS").isEqualTo("no client certificate");
    }

    // ---- traces of a conversation (ADR 0052, amended) -------------------------------------------------------------

    private static String steps(List<Tracer.Trace> traces) {
        StringBuilder out = new StringBuilder();
        traces.forEach(t -> t.stages.forEach(
                st -> out.append(st[0]).append(" | ").append(st[1]).append('\n')));
        return out.toString();
    }

    @Test
    void anEapTlsLoginIsTracedRoundByRoundWithItsHandshake() throws Exception {
        store.user("alice@corp.test", List.of(), List.of(new AttributeItem("Filter-Id", "=", "staff")));
        traced = new java.util.ArrayList<>();
        EapTlsPeer client = new EapTlsPeer(
                TestPki.clientContext(pki.client("alice@corp.test"), pki.ca),
                "radius.test",
                0,
                "TLSv1.3",
                1024,
                null,
                0);
        assertThat(converse(handler(1024, false, 65_536), "alice@corp.test", client))
                .isEqualTo(AccessHandler.ACCEPT);

        assertThat(traced).hasSizeGreaterThan(2);
        assertThat(traced)
                .extracting(t -> t.conversation)
                .as("one conversation")
                .containsOnly(traced.get(0).conversation);
        assertThat(traced.get(0).conversation).startsWith("e");
        assertThat(traced)
                .extracting(t -> t.round)
                .as("its rounds in order")
                .isEqualTo(java.util.stream.IntStream.rangeClosed(1, traced.size())
                        .boxed()
                        .toList());
        String steps = steps(traced);
        assertThat(steps)
                .contains("eap | EAP identity alice@corp.test: a new conversation, EAP-TLS offered first")
                .containsPattern("tls \\| TLS TLSv1\\.3, TLS_\\w+, a new session")
                .containsPattern(
                        "tls \\| TLS server certificate sent: CN=radius\\.corp\\.test, issued by .*, valid until"
                                + " \\d{4}-\\d{2}-\\d{2} \\(\\d+ days left\\)")
                .containsPattern("tls \\| TLS client certificate: CN=alice@corp\\.test.*; revocation not checked")
                .contains("eap | EAP round 1 of EAP-TLS: 1 byte to the device, waiting for its answer")
                .containsPattern("eap \\| EAP round 3 of EAP-TLS: \\d+ bytes to the device")
                .containsPattern("eap \\| EAP: EAP-TLS succeeded in \\d+ rounds");
        assertThat(steps)
                .as("never keys or the payload")
                .doesNotContain("PRIVATE")
                .doesNotContain("master");
    }

    @Test
    void aRefusedClientCertificateSaysWhyInTheTrace() throws Exception {
        traced = new java.util.ArrayList<>();
        EapTlsPeer stranger = new EapTlsPeer(
                TestPki.clientContext(other.client("mallory"), pki.ca), "radius.test", 0, "TLSv1.3", 1024, null, 0);
        assertThat(converse(handler(1024, false, 65_536), "mallory", stranger)).isEqualTo(AccessHandler.REJECT);
        Tracer.Trace last = traced.getLast();
        assertThat(last.reason).isTrue();
        assertThat(steps(List.of(last)))
                .as("the JDK's reason, as the decision")
                .containsPattern("decision \\| TLS handshake failed: .+")
                .doesNotContain("EAP: EAP-TLS failed in round")
                .as("one reason, the most precise")
                .doesNotContain("EAP method failed");
    }

    @Test
    void aPeapLoginTracesItsTunnelAndTheInnerMethod() throws Exception {
        store.user(
                "alice",
                List.of(new AttributeItem("NT-Password", ":=", HexFormatHolder.hex(MsChap.ntHash("Alice-Pw")))),
                List.of());
        traced = new java.util.ArrayList<>();
        assertThat(converse(
                        peap(),
                        "anonymous@corp.test",
                        peapClient("TLSv1.2", new PeapPeer("alice", "Alice-Pw")),
                        Peap.TYPE))
                .isEqualTo(AccessHandler.ACCEPT);
        String right = steps(traced);
        assertThat(right)
                .contains("eap | EAP identity anonymous@corp.test: a new conversation, PEAP offered first")
                .containsPattern("tls \\| TLS TLSv1\\.2, \\w+, a new session")
                .doesNotContain("TLS client certificate")
                .contains("tunnel | tunnel up: inner identity alice")
                .contains("tunnel | inner MS-CHAPv2 for alice: right")
                .containsPattern("eap \\| EAP: PEAP succeeded in \\d+ rounds");

        traced = new java.util.ArrayList<>();
        assertThat(converse(
                        peap(),
                        "anonymous@corp.test",
                        peapClient("TLSv1.2", new PeapPeer("alice", "wrong")),
                        Peap.TYPE))
                .isEqualTo(AccessHandler.REJECT);
        assertThat(steps(traced)).contains("tunnel | inner MS-CHAPv2 for alice: wrong");
    }

    @Test
    void aGoneConversationAndAnAbandonedOneSaySo() throws Exception {
        StoreAccessHandler h = handler(1024, false, 65_536);
        traced = new java.util.ArrayList<>();
        assertThat(handle(h, HandlerFixture.identity(1, "bob"), new byte[16])).isEqualTo(AccessHandler.REJECT);
        assertThat(steps(traced)).contains("decision | EAP State unknown, already used or expired");

        EapConversations.Conversation c = new EapConversations.Conversation("ap-1", "carol");
        c.traceId = "eabc1";
        c.rounds = 3;
        c.lastRound = 10_000;
        c.method = new EapTls(tlsConfigForTest(), "carol");
        Tracer.Row row = EapAuthenticator.abandonedTrace(c, 40_000);
        assertThat(row.decision()).isEqualTo("abandoned");
        assertThat(row.conversation()).isEqualTo("eabc1");
        assertThat(row.round()).as("after the last round it had").isEqualTo(4);
        assertThat(row.steps())
                .contains("abandoned in the TLS handshake (did the device trust the server certificate?)")
                .contains("the device's last answer was 30 s before");
    }

    private EapTlsConfig tlsConfigForTest() throws Exception {
        return new EapTlsConfig(
                EapTlsConfig.context(pki.serverPem, pki.serverKey, pki.caPem), List.of("TLSv1.3"), 1024, 65_536, false);
    }

    /** The conversation's own turns, traced: a Nak either way, a response of another method or to an older request. */
    @Test
    void naksAndOutOfTurnResponsesAreTraced() throws Exception {
        StoreAccessHandler h = handler(1024, false, 65_536, List.of("tls", "peap"), Map.of(), Map.of(), Map.of());
        traced = new java.util.ArrayList<>();
        assertThat(handle(h, HandlerFixture.identity(1, "anonymous"), null)).isEqualTo(AccessHandler.CHALLENGE);
        EapPacket offered = EapPacket.from(reply());
        assertThat(handle(
                        h,
                        new EapPacket(
                                EapPacket.CODE_RESPONSE, offered.identifier(), EapPacket.TYPE_NAK, new byte[] {25}),
                        state()))
                .isEqualTo(AccessHandler.CHALLENGE);
        EapPacket peap = EapPacket.from(reply());
        assertThat(handle(h, new EapPacket(EapPacket.CODE_RESPONSE, peap.identifier(), 21, new byte[] {0}), state()))
                .as("a response of another method")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(handle(h, HandlerFixture.identity(1, "anonymous"), null)).isEqualTo(AccessHandler.CHALLENGE);
        EapPacket tls = EapPacket.from(reply());
        assertThat(handle(
                        h,
                        new EapPacket(
                                EapPacket.CODE_RESPONSE, tls.identifier() - 1 & 0xFF, EapTls.TYPE, new byte[] {0}),
                        state()))
                .as("a response to an earlier request is not answered")
                .isEqualTo(AccessHandler.DROP);
        assertThat(steps(traced))
                .contains("eap | EAP Nak: the device does not do EAP-TLS and asks for PEAP; PEAP started")
                .contains("eap | EAP response to an earlier request (identifier " + (tls.identifier() - 1 & 0xFF))
                .contains("decision | EAP response of EAP-TTLS in a conversation of PEAP");

        traced = new java.util.ArrayList<>();
        assertThat(handle(h, HandlerFixture.identity(1, "anonymous"), null)).isEqualTo(AccessHandler.CHALLENGE);
        assertThat(handle(
                        h,
                        new EapPacket(
                                EapPacket.CODE_RESPONSE,
                                EapPacket.from(reply()).identifier(),
                                EapPacket.TYPE_NAK,
                                new byte[] {4, 6}),
                        state()))
                .isEqualTo(AccessHandler.REJECT);
        assertThat(steps(traced))
                .containsPattern(
                        "decision \\| EAP Nak: the device wants .+, .+, none of which this" + " server offers");
    }

    @Test
    void anEapResponseThatStartsNothingSaysWhy() throws Exception {
        StoreAccessHandler h = handler(1024, false, 65_536);
        traced = new java.util.ArrayList<>();
        assertThat(handle(h, new EapPacket(EapPacket.CODE_RESPONSE, 1, EapTls.TYPE, new byte[] {0}), null))
                .isEqualTo(AccessHandler.REJECT);
        assertThat(handle(h, HandlerFixture.identity(1, ""), null)).isEqualTo(AccessHandler.REJECT);
        assertThat(steps(traced))
                .contains("decision | EAP response without State that is not an Identity: no conversation to continue")
                .contains("decision | EAP Identity response is empty");
    }

    @Test
    void aResumedHandshakeIsTracedAsResumed() throws Exception {
        StoreAccessHandler h = tlsWith(
                server("resume", pki.ca, TestPki.KeyType.EC, Duration.ofMinutes(5)), CertificateIdentity.Check.MATCH);
        javax.net.ssl.SSLContext device = TestPki.clientContext(pki.client("laptop-9"), pki.ca);
        assertThat(tls(h, "laptop-9", device, "TLSv1.2")).isEqualTo(AccessHandler.ACCEPT);
        Thread.sleep(20); // the session must be older than the next conversation
        traced = new java.util.ArrayList<>();
        assertThat(tls(h, "laptop-9", device, "TLSv1.2")).isEqualTo(AccessHandler.ACCEPT);
        assertThat(steps(traced))
                .containsPattern("tls \\| TLS TLSv1\\.2, \\w+, a session resumed from an earlier login")
                .as("no certificates are sent on a resumption")
                .doesNotContain("TLS server certificate sent");
        java.time.Instant now = java.time.Instant.now();
        assertThat(TlsTunnel.describe(pki.issue(
                                "gone",
                                pki.ca,
                                TestPki.KeyType.EC,
                                false,
                                now.minus(30, java.time.temporal.ChronoUnit.DAYS),
                                now.minus(1, java.time.temporal.ChronoUnit.DAYS))
                        .certificate()))
                .as("a certificate past its last day says so")
                .startsWith("CN=gone, issued by ")
                .endsWith(" (expired)");
    }

    /** ADR 0052, amended: past the cap, only a conversation traced from its start goes on being traced. */
    @Test
    void pastTheCapAConversationTracedFromItsStartKeepsItsRoundsAndAnotherGetsNone() throws Exception {
        EapTlsPeer client = new EapTlsPeer(
                TestPki.clientContext(pki.client("alice@corp.test"), pki.ca),
                "radius.test",
                0,
                "TLSv1.3",
                1024,
                null,
                0);
        traced = new java.util.ArrayList<>();
        laterOverCap = true;
        assertThat(converse(handler(1024, false, 65_536), "alice@corp.test", client))
                .isEqualTo(AccessHandler.ACCEPT);
        assertThat(traced).hasSizeGreaterThan(2);
        assertThat(traced)
                .extracting(t -> t.conversation)
                .as("traced from its start: every round kept, under one id")
                .containsOnly(traced.getFirst().conversation)
                .doesNotContainNull();

        traced = new java.util.ArrayList<>();
        firstCapped = true;
        EapTlsPeer again = new EapTlsPeer(
                TestPki.clientContext(pki.client("alice@corp.test"), pki.ca),
                "radius.test",
                0,
                "TLSv1.3",
                1024,
                null,
                0);
        assertThat(converse(handler(1024, false, 65_536), "alice@corp.test", again))
                .isEqualTo(AccessHandler.ACCEPT);
        assertThat(traced).isNotEmpty();
        assertThat(traced)
                .extracting(t -> t.conversation)
                .as("its first round left out: no id, so the tracer keeps none of its rounds")
                .containsOnlyNulls();
    }
}
