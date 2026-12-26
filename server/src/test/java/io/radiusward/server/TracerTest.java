/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.radius.codec.RadiusPacket;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

class TracerTest {

    static final NasClient NAS = AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OFF)
            .clients()
            .iterator()
            .next();

    static RadiusPacket packet(byte[] bytes) {
        RadiusPacket p = new RadiusPacket();
        p.wrap(new UnsafeBuffer(bytes), 0, bytes.length);
        return p;
    }

    static RadiusPacket request(String user, String station) {
        return packet(HandlerFixture.AccessRequestBuilder.pap(
                user,
                "very-secret-password",
                HandlerFixture.AccessRequestBuilder.attribute(31, station.getBytes(StandardCharsets.US_ASCII))));
    }

    @Test
    void vendorAttributesAreNamedWithTheirVendorAndMsChapValuesStayHidden() {
        Tracer tracer = new Tracer(
                HandlerFixture.DICTIONARY,
                List.of(new Tracer.Condition(Tracer.Kind.USER, "User", Long.MAX_VALUE)),
                () -> 1000);
        RadiusPacket request = packet(HandlerFixture.msChap2("User", "clientPass"));
        Tracer.Trace trace = tracer.start(request, NAS);
        String text = tracer.render(trace, request, NAS, AccessHandler.REJECT, new UnsafeBuffer(new byte[20]), 0);
        assertThat(text)
                .contains("Microsoft.CHAP-Challenge = <16 bytes>", "Microsoft.CHAP2-Response = <50 bytes>")
                .doesNotContain("0x")
                .doesNotContain("virtual server");
        trace = tracer.start(request, NAS);
        trace.virtualServer = "harbour"; // as the worker sets it (ADR 0074, V4)
        assertThat(tracer.render(trace, request, NAS, AccessHandler.REJECT, new UnsafeBuffer(new byte[20]), 0))
                .contains("from NAS " + NAS.name() + " of virtual server harbour -> ");
    }

    @Test
    void conditionsSelectRequestsAndSecretsStayHidden() {
        long[] now = {1000};
        Tracer tracer = new Tracer(
                HandlerFixture.DICTIONARY,
                List.of(
                        new Tracer.Condition(Tracer.Kind.USER, "alice", Long.MAX_VALUE),
                        new Tracer.Condition(Tracer.Kind.STATION, "aabbcc", Long.MAX_VALUE)),
                () -> now[0]);
        Tracer.Trace trace = tracer.start(request("alice", "11-22"), NAS);
        assertThat(trace).isNotNull();
        assertThat(tracer.start(request("bob", "11-22"), NAS)).isNull();
        assertThat(tracer.start(request("bob", "AA:BB:CC"), NAS))
                .as("station, normalized")
                .isNotNull();

        trace.because("outside Login-Time Wk0800-1700");
        byte[] reply = new byte[RadiusPacket.HEADER_LENGTH + 7];
        reply[RadiusPacket.HEADER_LENGTH] = 18;
        reply[RadiusPacket.HEADER_LENGTH + 1] = 7;
        System.arraycopy("Hello".getBytes(StandardCharsets.US_ASCII), 0, reply, RadiusPacket.HEADER_LENGTH + 2, 5);
        String text =
                tracer.render(trace, request("alice", "11-22"), NAS, AccessHandler.REJECT, new UnsafeBuffer(reply), 7);
        assertThat(text)
                .contains("Access-Reject", "User-Name = alice", "User-Password = <", "Calling-Station-Id = 11-22")
                .contains("outside Login-Time Wk0800-1700", "reply: Reply-Message = Hello")
                .doesNotContain("very-secret", "credentials or method rejected");

        Tracer.Trace plain = tracer.start(request("alice", "x"), NAS);
        assertThat(tracer.render(plain, request("alice", "x"), NAS, AccessHandler.REJECT, new UnsafeBuffer(reply), 0))
                .contains("credentials or method rejected");
        Tracer.Trace dropped = tracer.start(request("alice", "x"), NAS);
        assertThat(tracer.render(dropped, request("alice", "x"), NAS, AccessHandler.DROP, new UnsafeBuffer(reply), 7))
                .contains("-> no answer")
                .doesNotContain("reply:");

        tracer.add(Tracer.Kind.NAS, NAS.name(), Duration.ofSeconds(10));
        assertThat(tracer.start(request("carol", "x"), NAS)).isNotNull();
        now[0] += 10_000;
        assertThat(tracer.start(request("carol", "x"), NAS)).as("expired").isNull();
        assertThat(tracer.conditions()).hasSize(2);
        tracer.clear();
        assertThat(tracer.conditions()).hasSize(2);

        Tracer none = Tracer.from(Config.of(Map.of()), HandlerFixture.DICTIONARY);
        assertThat(none.start(request("alice", "x"), NAS)).isNull();
        Tracer configured = Tracer.from(
                Config.of(Map.of("trace.users", "alice", "trace.nas", "edge", "trace.stations", "AA-BB")),
                HandlerFixture.DICTIONARY);
        assertThat(configured.conditions())
                .extracting(Tracer.Condition::value)
                .containsExactly("alice", "edge", "aabb");
    }

    @Test
    void theApi() throws Exception {
        Tracer tracer = Tracer.from(Config.of(Map.of()), HandlerFixture.DICTIONARY);
        assertThatThrownBy(() -> tracer.api("short")).isInstanceOf(ConfigException.class);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/trace", tracer.api("a-token-of-16-chars"));
        server.start();
        try (HttpClient client = HttpClient.newHttpClient()) {
            String base = "http://127.0.0.1:" + server.getAddress().getPort() + "/trace";
            java.util.function.BiFunction<String, String, HttpResponse<String>> call = (method, query) -> {
                try {
                    return client.send(
                            HttpRequest.newBuilder(URI.create(base + query))
                                    .header("Authorization", "Bearer a-token-of-16-chars")
                                    .method(method, HttpRequest.BodyPublishers.noBody())
                                    .build(),
                            HttpResponse.BodyHandlers.ofString());
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            };
            assertThat(client.send(
                                    HttpRequest.newBuilder(URI.create(base)).build(),
                                    HttpResponse.BodyHandlers.ofString())
                            .statusCode())
                    .isEqualTo(401);
            HttpResponse<String> added = call.apply("POST", "?user=alice&for=10m");
            assertThat(added.statusCode()).isEqualTo(200);
            assertThat(added.body()).contains("\"user\":\"alice\"");
            assertThat(call.apply("POST", "?station=AA-BB").body()).contains("\"station\":\"aabb\"");
            assertThat(tracer.start(request("alice", "x"), NAS)).isNotNull();
            assertThat(call.apply("GET", "").body()).contains("alice", "aabb");
            assertThat(call.apply("POST", "?user=x&for=2d").statusCode()).isEqualTo(400);
            assertThat(call.apply("POST", "?user=x&for=soon").statusCode()).isEqualTo(400);
            assertThat(call.apply("POST", "?for=1m").statusCode()).isEqualTo(400);
            assertThat(call.apply("PUT", "").statusCode()).isEqualTo(405);
            assertThat(call.apply("DELETE", "").body()).endsWith("\"conditions\":[]}");
            assertThat(tracer.start(request("alice", "x"), NAS)).isNull();
        } finally {
            server.stop(0);
        }
    }

    /** ADR 0052, amended: a trace kept as a row, with its stages; who asked and why; one stopped; a busy NAS sampled. */
    @Test
    void aTraceIsKeptAsARowWithItsStagesAndABusyConditionIsSampled() throws Exception {
        long[] now = {5_000};
        Tracer tracer = new Tracer(HandlerFixture.DICTIONARY, List.of(), () -> now[0], 2);
        List<Tracer.Row> kept = new java.util.ArrayList<>();
        tracer.store(kept::add);
        String id = tracer.add(Tracer.Kind.USER, "alice", Duration.ofMinutes(15), null, "ada", "ticket 4711");
        RadiusPacket request = request("alice", "AA-BB-CC-00-00-01");
        Tracer.Trace trace = tracer.start(request, NAS, "harbour");
        trace.virtualServer = "harbour";
        trace.note("group applies: staff");
        trace.because("outside Login-Time Wk0800-1700");
        tracer.finish(trace, request, NAS, AccessHandler.REJECT, new UnsafeBuffer(new byte[20]), 0);
        assertThat(kept).hasSize(1);
        Tracer.Row row = kept.getFirst();
        assertThat(row.conditionId()).isEqualTo(id);
        assertThat(row.user()).isEqualTo("alice");
        assertThat(row.station()).isEqualTo("AA-BB-CC-00-00-01");
        assertThat(row.nas()).isEqualTo(NAS.name());
        assertThat(row.virtualServer()).isEqualTo("harbour");
        assertThat(row.decision()).isEqualTo("Access-Reject");
        assertThat(row.request())
                .contains("User-Name = alice", "User-Password = <")
                .doesNotContain("very-secret");
        assertThat(row.steps())
                .startsWith("[")
                .contains("{\"stage\":\"request\",\"text\":\"request: ")
                .contains("{\"stage\":\"group\",\"text\":\"group applies: staff\"}")
                .contains("{\"stage\":\"decision\",\"text\":\"outside Login-Time Wk0800-1700\"}");

        assertThat(tracer.start(request, NAS, "harbour"))
                .as("the second of this second")
                .isNotNull();
        assertThat(tracer.start(request, NAS, "harbour"))
                .as("over the cap: a sample, not every request")
                .isNull();
        assertThat(tracer.capped()).isEqualTo(1);
        now[0] += 1_000;
        assertThat(tracer.start(request, NAS, "harbour")).as("a new second").isNotNull();

        com.sun.net.httpserver.HttpHandler api = tracer.api("the-trace-token-of-16");
        String listed = call(api, "GET", "/trace", "the-trace-token-of-16").body();
        assertThat(listed)
                .contains(
                        "\"id\":\"" + id + "\"",
                        "\"by\":\"ada\"",
                        "\"reason\":\"ticket 4711\"",
                        "\"maxPerSecond\":2",
                        "\"capped\":1");
        assertThat(call(api, "POST", "/trace?user=bob&for=1h&by=otto&reason=wifi", "the-trace-token-of-16")
                        .body())
                .contains("\"by\":\"otto\"");
        assertThat(call(api, "DELETE", "/trace/nope", "the-trace-token-of-16").status())
                .isEqualTo(404);
        assertThat(call(api, "DELETE", "/trace/" + id, "the-trace-token-of-16").body())
                .as("only that one stopped")
                .doesNotContain(id)
                .contains("\"user\":\"bob\"");
        assertThat(tracer.start(request, NAS, "harbour"))
                .as("alice's trace stopped")
                .isNull();
        assertThat(Tracer.Trace.stage("reply: Reply-Message = x")).isEqualTo("reply");
        assertThat(Tracer.Trace.stage("user not in any store: alice")).isEqualTo("store");
        assertThat(Tracer.Trace.stage("address from pool vpn")).isEqualTo("pool");
        assertThat(Tracer.Trace.stage("TLS TLSv1.3, TLS_AES_128_GCM_SHA256, a new session"))
                .isEqualTo("tls");
        assertThat(Tracer.Trace.stage("tunnel up: inner identity alice")).isEqualTo("tunnel");
        assertThat(Tracer.Trace.stage("user found in store main")).isEqualTo("store");
        assertThat(Tracer.Trace.stage("TACACS+ login from device sw-3: ...")).isEqualTo("tacacs");
        assertThat(Tracer.Trace.stage("rule at line 7 of the TACACS+ rules matches dave on sw-3"))
                .isEqualTo("rule");
        assertThat(Tracer.Trace.stage("group membership of dave: helpdesk")).isEqualTo("group");
        assertThat(Tracer.Trace.stage("rule at line 16 of the TACACS+ rules matches pool-guest on local"))
                .as("a user named pool-… is not a pool")
                .isEqualTo("rule");
        assertThat(Tracer.Trace.stage("IP pool has no free address: vpn")).isEqualTo("pool");
        assertThat(Tracer.Trace.stage("no such pool: vpn")).isEqualTo("pool");
        assertThat(Tracer.Trace.stage("inner MS-CHAPv2 for alice: right")).isEqualTo("tunnel");
        assertThat(Tracer.Trace.stage("EAP: PEAP succeeded in 9 rounds")).isEqualTo("eap");
    }

    /** ADR 0074, V4c: a virtual server's token traces requests on its ports only, and sees only its conditions. */
    @Test
    void aVirtualServersTokenTracesItsOwnPortsOnly() throws Exception {
        long[] now = {1000};
        Tracer tracer = new Tracer(HandlerFixture.DICTIONARY, List.of(), () -> now[0]);
        VirtualServers servers = VirtualServers.from(
                io.radiusward.common.config.Config.of(java.util.Map.of(
                        "virtual-server.harbour.accounting.port", "0",
                        "virtual-server.harbour.api.token", "a-harbour-token-of-16")),
                "127.0.0.1",
                0,
                -1);
        com.sun.net.httpserver.HttpHandler api =
                tracer.api(ApiTokens.of("trace.api.token", "the-trace-token-of-16", servers));
        String harbour = "a-harbour-token-of-16";

        assertThat(call(api, "POST", "/trace?user=alice", harbour).status()).isEqualTo(200);
        assertThat(tracer.start(request("alice", "11-22"), NAS, "default"))
                .as("set by harbour's token: not on default's ports")
                .isNull();
        assertThat(tracer.start(request("alice", "11-22"), NAS, "harbour")).isNotNull();

        assertThat(call(api, "POST", "/trace?user=bob", "the-trace-token-of-16").status())
                .isEqualTo(200);
        assertThat(tracer.start(request("bob", "11-22"), NAS, "harbour"))
                .as("trace.api.token: any")
                .isNotNull();
        assertThat(call(api, "GET", "/trace", harbour).body()).contains("alice").doesNotContain("bob");
        assertThat(call(api, "GET", "/trace", "the-trace-token-of-16").body())
                .contains("alice")
                .contains("bob");

        assertThat(call(api, "DELETE", "/trace", harbour).body()).doesNotContain("alice");
        assertThat(call(api, "GET", "/trace", "the-trace-token-of-16").body())
                .as("only its own removed")
                .doesNotContain("alice")
                .contains("bob");
        assertThat(call(api, "GET", "/trace", "wrong-token-of-16-chars").status())
                .isEqualTo(401);
    }

    private static CoaApiTest.Answer call(
            com.sun.net.httpserver.HttpHandler api, String method, String uri, String token) throws Exception {
        CoaApiTest.Exchange exchange = new CoaApiTest.Exchange(method, uri, token, "");
        api.handle(exchange);
        return exchange.answer.get(5, java.util.concurrent.TimeUnit.SECONDS);
    }

    static RadiusPacket withState(String user) {
        return packet(HandlerFixture.AccessRequestBuilder.pap(
                user, "very-secret-password", HandlerFixture.AccessRequestBuilder.attribute(24, new byte[] {1, 2, 3, 4
                })));
    }

    /** Past the cap, a later round of a traced EAP conversation is still kept, so its trace has no gap. */
    @Test
    void pastTheCapOnlyLaterRoundsOfATracedConversationAreKept() {
        long[] now = {5_000};
        Tracer tracer = new Tracer(HandlerFixture.DICTIONARY, List.of(), () -> now[0], 1);
        List<Tracer.Row> kept = new java.util.ArrayList<>();
        tracer.store(kept::add);
        tracer.add(Tracer.Kind.USER, "alice", Duration.ofMinutes(15));
        Tracer.Trace first = tracer.start(request("alice", "x"), NAS);
        assertThat(first.overCap).isFalse();

        assertThat(tracer.start(request("alice", "x"), NAS))
                .as("no State: a new request, over the cap")
                .isNull();
        assertThat(tracer.capped()).isEqualTo(1);

        RadiusPacket round = withState("alice");
        Tracer.Trace untraced = tracer.start(round, NAS);
        assertThat(untraced.overCap).as("a State: perhaps a later round").isTrue();
        tracer.finish(untraced, round, NAS, AccessHandler.CHALLENGE, new UnsafeBuffer(new byte[20]), 0);
        assertThat(kept).as("no round of a traced conversation: left out").isEmpty();
        assertThat(tracer.capped()).isEqualTo(2);

        Tracer.Trace later = tracer.start(round, NAS);
        later.conversation = "e1"; // as EapAuthenticator sets it for a conversation traced from its start
        later.round = 3;
        tracer.finish(later, round, NAS, AccessHandler.CHALLENGE, new UnsafeBuffer(new byte[20]), 0);
        assertThat(kept).extracting(Tracer.Row::conversation).containsExactly("e1");
        assertThat(tracer.capped()).isEqualTo(2);
    }

    /** A NUL fails a whole batch in PostgreSQL, and a long value fills the queue: neither reaches the row. */
    @Test
    void aKeptTraceHasNoNulAndStaysSmall() {
        assertThat(Tracer.storable("a\0b", 10)).isEqualTo("a\uFFFDb");
        assertThat(Tracer.storable("x".repeat(12), 10)).isEqualTo("xxxxxxxxxx… (12 characters)");
        assertThat(Tracer.storable(null, 10)).isNull();
        assertThat(Tracer.storable("short", 10))
                .isSameAs(Tracer.storable("short", 10))
                .isEqualTo("short");

        Tracer tracer = new Tracer(HandlerFixture.DICTIONARY, List.of(), () -> 1000);
        tracer.add(Tracer.Kind.USER, "al\0ce", Duration.ofMinutes(15));
        RadiusPacket request = request("al\0ce", "x".repeat(200));
        Tracer.Trace trace = tracer.start(request, NAS);
        for (int i = 0; i < 40; i++) {
            trace.note("check " + i + ": " + "v".repeat(Tracer.MAX_TEXT));
        }
        Tracer.Row row = tracer.row(trace, AccessHandler.REJECT);
        assertThat(row.user()).isEqualTo("al\uFFFDce");
        assertThat(row.request()).doesNotContain("\0");
        assertThat(row.steps())
                .doesNotContain("\\u0000")
                .contains("characters)")
                .contains("further steps left out of the kept trace");
        assertThat(row.steps().length()).isLessThan(Tracer.MAX_STEPS_TEXT + 2 * Tracer.MAX_TEXT);
        assertThat(trace.steps.toString()).as("the log line keeps every step").contains("check 39: ");
    }

    @Test
    void secretsInATacacsCommandAreHiddenInItsTrace() {
        assertThat(Tracer.withoutSecrets("username bob secret 5 $1$abc")).isEqualTo("username bob secret 5 <hidden>");
        assertThat(Tracer.withoutSecrets("enable secret Cl3ar")).isEqualTo("enable secret <hidden>");
        assertThat(Tracer.withoutSecrets("snmp-server community PUBLIC RO"))
                .isEqualTo("snmp-server community <hidden> RO");
        assertThat(Tracer.withoutSecrets("tacacs-server key 7 0822455D0A16")).isEqualTo("tacacs-server key 7 <hidden>");
        assertThat(Tracer.withoutSecrets("snmp-server user u g v3 auth sha AuthPass priv aes 128 PrivPass"))
                .isEqualTo("snmp-server user u g v3 auth sha <hidden> priv aes 128 <hidden>");
        assertThat(Tracer.withoutSecrets("Password Topsecret")).isEqualTo("Password <hidden>");
        assertThat(Tracer.withoutSecrets("show running-config")).isEqualTo("show running-config");
        assertThat(Tracer.withoutSecrets("key")).as("nothing after it").isEqualTo("key");
    }

    @Test
    void aTacacsRequestIsDescribedOnlyWhenTraced() {
        Tracer tracer = new Tracer(HandlerFixture.DICTIONARY, List.of(), () -> 1000);
        tracer.add(Tracer.Kind.USER, "dave", Duration.ofMinutes(15));
        int[] built = {0};
        java.util.function.Supplier<String> request = () -> {
            built[0]++;
            return "TACACS+ authorization of show version";
        };
        assertThat(tracer.startTacacs("erin", "sw-3", "", "default", request)).isNull();
        assertThat(built[0]).as("not traced: not built").isZero();
        Tracer.Trace trace = tracer.startTacacs("dave", "sw-3", "", "default", request);
        assertThat(built[0]).isEqualTo(1);
        assertThat(trace.request).isEqualTo("TACACS+ authorization of show version");
    }
}
