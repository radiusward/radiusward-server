/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpContext;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpPrincipal;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * The CoA API (ADR 0036) on exchanges played by the test: the bearer token, the method, what each path takes, and how
 * the outcome of the CoA service becomes a status — 200 with one result per session, 400 for the caller's mistakes, 503
 * when the cluster does not answer, 500 for anything else.
 */
class CoaApiTest {

    static final String TOKEN = "t0ken";

    private final StoreSweepTest.Cluster cluster = new StoreSweepTest.Cluster();
    private CoaApi api;

    @AfterEach
    void close() throws Exception {
        if (api != null) {
            api.close();
        }
        cluster.close();
    }

    private static CoaService service(ClusterQueries queries) {
        return new CoaService(
                CoaConfig.DISABLED,
                AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OFF),
                queries,
                null, // the fake cluster knows no session: nothing is sent
                HandlerFixture.DICTIONARY,
                new RadsecLink(new NasClient[0]),
                null);
    }

    /** An exchange as the JDK's HTTP server hands it over; the answer completes {@link #answer}. */
    static class Exchange extends HttpExchange {
        final Headers requestHeaders = new Headers();
        final Headers responseHeaders = new Headers();
        final CompletableFuture<Answer> answer = new CompletableFuture<>();
        private final String method;
        private final URI uri;
        private final byte[] body;
        private int status = -1;
        private final ByteArrayOutputStream out = new ByteArrayOutputStream() {
            @Override
            public void close() {
                answer.complete(new Answer(status, toString(StandardCharsets.UTF_8)));
            }
        };

        Exchange(String method, String uri, String token, String body) {
            this.method = method;
            this.uri = URI.create(uri);
            this.body = body.getBytes(StandardCharsets.UTF_8);
            if (token != null) {
                requestHeaders.add("Authorization", "Bearer " + token);
            }
        }

        @Override
        public Headers getRequestHeaders() {
            return requestHeaders;
        }

        @Override
        public Headers getResponseHeaders() {
            return responseHeaders;
        }

        @Override
        public URI getRequestURI() {
            return uri;
        }

        @Override
        public String getRequestMethod() {
            return method;
        }

        @Override
        public HttpContext getHttpContext() {
            return null;
        }

        @Override
        public void close() {}

        @Override
        public InputStream getRequestBody() {
            return new ByteArrayInputStream(body);
        }

        @Override
        public OutputStream getResponseBody() {
            return out;
        }

        @Override
        public void sendResponseHeaders(int rCode, long responseLength) throws IOException {
            status = rCode;
        }

        @Override
        public InetSocketAddress getRemoteAddress() {
            return null;
        }

        @Override
        public int getResponseCode() {
            return status;
        }

        @Override
        public InetSocketAddress getLocalAddress() {
            return null;
        }

        @Override
        public String getProtocol() {
            return "HTTP/1.1";
        }

        @Override
        public Object getAttribute(String name) {
            return null;
        }

        @Override
        public void setAttribute(String name, Object value) {}

        @Override
        public void setStreams(InputStream i, OutputStream o) {}

        @Override
        public HttpPrincipal getPrincipal() {
            return null;
        }
    }

    record Answer(int status, String body) {}

    private Answer call(String method, String uri, String body) throws Exception {
        return call(new Exchange(method, uri, TOKEN, body));
    }

    private Answer call(Exchange exchange) throws Exception {
        api.handle(exchange);
        return exchange.answer.get(10, TimeUnit.SECONDS);
    }

    @Test
    void onlyPostWithTheTokenIsTakenAndEachPathChecksItsBody() throws Exception {
        api = new CoaApi(service(cluster.queries), TOKEN);
        assertThat(call(new Exchange("POST", "/coa/disconnect?user=alice", null, "")))
                .isEqualTo(new Answer(401, "{\"error\":\"missing or wrong bearer token\"}"));
        assertThat(call(new Exchange("POST", "/coa/disconnect?user=alice", "wrong", ""))
                        .status())
                .isEqualTo(401);
        assertThat(call("GET", "/coa/disconnect?user=alice", ""))
                .isEqualTo(new Answer(405, "{\"error\":\"POST expected\"}"));
        assertThat(call("POST", "/coa/update?user=alice", " \n"))
                .isEqualTo(new Answer(400, "{\"error\":\"/coa/update needs attributes in the body\"}"));
        assertThat(call("POST", "/coa/disconnect?user=alice", "Session-Timeout = 600"))
                .isEqualTo(new Answer(400, "{\"error\":\"/coa/disconnect takes no body\"}"));
        assertThat(call("POST", "/coa/disconnect?nas=local", ""))
                .as("a session needs its NAS entry and its Acct-Session-Id")
                .isEqualTo(
                        new Answer(
                                400,
                                "{\"error\":\"user=<name>, nas=<entry>&session=<Acct-Session-Id>, or session-key=<the session's key>\"}"));
        assertThat(call("POST", "/coa/disconnect?session=s-1", "").status()).isEqualTo(400);
        assertThat(cluster.usersAsked).as("none of them reached the cluster").isEmpty();
    }

    /** ADR 0082: a session its NAS no longer has is closed in the cluster, by its key, without asking the NAS. */
    @Test
    void aSessionTheNasNoLongerHasIsClosedInTheCluster() throws Exception {
        io.radiusward.common.config.Config config = io.radiusward.common.config.Config.of(Map.of(
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.api.token", "a-harbour-token-of-16",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "s",
                "nas.hotel.address", "127.0.0.2",
                "nas.hotel.secret", "s",
                "nas.hotel.virtual-server", "harbour"));
        VirtualServers servers = VirtualServers.from(config, "127.0.0.1", 0, -1);
        CoaService service = new CoaService(
                CoaConfig.DISABLED,
                NasRegistry.configured(config),
                cluster.queries,
                null,
                HandlerFixture.DICTIONARY,
                new RadsecLink(new NasClient[0]),
                null);
        service.virtualServers(servers);
        api = new CoaApi(service, ApiTokens.of("coa.api.token", "the-coa-token-of-16", servers));
        int local = NasRegistry.configured(config).clients().stream()
                .filter(c -> c.name().equals("local"))
                .findFirst()
                .orElseThrow()
                .id();
        cluster.byKey.put(8L, StoreSweepTest.session(8, local, "eli"));
        cluster.byKey.put(9L, StoreSweepTest.session(9, local, "fay"));
        String eight = new java.util.UUID(0, 8).toString();
        String admin = "the-coa-token-of-16";

        assertThat(call(new Exchange("POST", "/coa/close?session-key=" + eight, "a-harbour-token-of-16", "")))
                .as("default's session: not harbour's to close")
                .isEqualTo(new Answer(403, "{\"error\":\"this token reaches virtual server harbour\"}"));
        assertThat(cluster.closesAsked).as("refused before the cluster").isEmpty();
        assertThat(call(new Exchange("POST", "/coa/close?session-key=" + eight, admin, "")))
                .isEqualTo(new Answer(200, "{\"result\":\"closed\"}"));
        assertThat(cluster.closesAsked).containsExactly(8L);
        assertThat(call(new Exchange("POST", "/coa/close?session-key=" + eight, admin, ""))
                        .status())
                .as("closed already: no open session has the key")
                .isEqualTo(404);
        assertThat(cluster.closesAsked).as("not asked again").containsExactly(8L);

        cluster.closeOutcome = io.radiusward.protocol.SessionCloseOutcome.UNSUPPORTED;
        Answer old = call(new Exchange("POST", "/coa/close?session-key=" + new java.util.UUID(0, 9), admin, ""));
        assertThat(old.status())
                .as("the cluster does not run state version 13 yet")
                .isEqualTo(409);
        assertThat(old.body()).contains("state version 13");
        assertThat(cluster.byKey).as("nothing closed").containsKey(9L);

        assertThat(call(new Exchange("POST", "/coa/close?session-key=nope", admin, ""))
                        .status())
                .isEqualTo(400);
        assertThat(call(new Exchange("POST", "/coa/close", admin, "")).status()).isEqualTo(400);
        assertThat(call(new Exchange("POST", "/coa/close?session-key=" + eight, admin, "Session-Timeout = 1")))
                .isEqualTo(new Answer(400, "{\"error\":\"/coa/close takes no body\"}"));
        assertThat(call(new Exchange("POST", "/coa/remove?user=eli", admin, "")).status())
                .as("an unknown path is no Disconnect")
                .isEqualTo(404);
    }

    /** ADR 0074, V4c: a virtual server's token reaches its users and NAS entries only; coa.api.token every one. */
    @Test
    void aVirtualServersTokenReachesThatVirtualServerOnly() throws Exception {
        io.radiusward.common.config.Config config = io.radiusward.common.config.Config.of(Map.of(
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.api.token", "a-harbour-token-of-16",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "s",
                "nas.hotel.address", "127.0.0.2",
                "nas.hotel.secret", "s",
                "nas.hotel.virtual-server", "harbour"));
        VirtualServers servers = VirtualServers.from(config, "127.0.0.1", 0, -1);
        CoaService service = new CoaService(
                CoaConfig.DISABLED,
                NasRegistry.configured(config),
                cluster.queries,
                null,
                HandlerFixture.DICTIONARY,
                new RadsecLink(new NasClient[0]),
                null);
        service.virtualServers(servers);
        api = new CoaApi(service, ApiTokens.of("coa.api.token", "the-coa-token-of-16", servers));
        String harbour = "a-harbour-token-of-16";

        assertThat(call(new Exchange("POST", "/coa/disconnect?user=alice", harbour, "")))
                .as("its own users by default")
                .isEqualTo(new Answer(200, "{\"sessions\":[]}"));
        assertThat(cluster.usersAsked)
                .containsExactly(UserKeys.user(
                        UserKeys.salt("harbour"),
                        new org.agrona.concurrent.UnsafeBuffer(
                                "alice".getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                        0,
                        5));
        assertThat(call(new Exchange("POST", "/coa/disconnect?user=alice&virtual-server=default", harbour, "")))
                .isEqualTo(new Answer(403, "{\"error\":\"this token reaches virtual server harbour\"}"));
        assertThat(call(new Exchange("POST", "/coa/disconnect?nas=local&session=s-1", harbour, ""))
                        .status())
                .as("default's NAS entry")
                .isEqualTo(403);
        assertThat(call(new Exchange("POST", "/coa/disconnect?nas=nowhere&session=s-1", harbour, ""))
                        .status())
                .as("an unknown name answers as another's: a scoped token cannot probe which names exist")
                .isEqualTo(403);
        assertThat(call(new Exchange("POST", "/coa/disconnect?nas=hotel&session=s-1", harbour, ""))
                        .status())
                .as("its own NAS entry: past the token, to the cluster, which knows no such session")
                .isEqualTo(200);
        int hotel = NasRegistry.configured(config).clients().stream()
                .filter(c -> c.name().equals("hotel"))
                .findFirst()
                .orElseThrow()
                .id();
        int local = NasRegistry.configured(config).clients().stream()
                .filter(c -> c.name().equals("local"))
                .findFirst()
                .orElseThrow()
                .id();
        cluster.byKey.put(7L, StoreSweepTest.session(7, hotel, "dora"));
        cluster.byKey.put(8L, StoreSweepTest.session(8, local, "eli"));
        String seven = new java.util.UUID(0, 7).toString();
        String eight = new java.util.UUID(0, 8).toString();
        assertThat(call(new Exchange("POST", "/coa/disconnect?session-key=" + seven, harbour, ""))
                        .status())
                .as("a session of its own NAS entry, by its key: past the token (this service has no CoA sender)")
                .isNotEqualTo(403);
        assertThat(call(new Exchange("POST", "/coa/disconnect?session-key=" + eight, harbour, "")))
                .as("default's session")
                .isEqualTo(new Answer(403, "{\"error\":\"this token reaches virtual server harbour\"}"));
        assertThat(call(new Exchange("POST", "/coa/disconnect?session-key=" + new java.util.UUID(0, 9), harbour, "")))
                .as("no such session: none, whoever asks")
                .isEqualTo(new Answer(200, "{\"sessions\":[]}"));
        assertThat(call(new Exchange("POST", "/coa/disconnect?session-key=" + eight, "the-coa-token-of-16", ""))
                        .status())
                .as("coa.api.token reaches every virtual server's sessions: past the token")
                .isNotEqualTo(403);
        assertThat(call(new Exchange("POST", "/coa/disconnect?session-key=nope", harbour, ""))
                        .status())
                .isEqualTo(400);
        assertThat(call(new Exchange(
                                "POST", "/coa/disconnect?user=bob&virtual-server=harbour", "the-coa-token-of-16", ""))
                        .status())
                .as("coa.api.token reaches every virtual server")
                .isEqualTo(200);
        assertThat(cluster.usersAsked).hasSize(2);
    }

    @Test
    void aUserWithoutSessionsIsAnsweredWithNone() throws Exception {
        api = new CoaApi(service(cluster.queries), TOKEN);
        assertThat(call("POST", "/coa/update?user=alice", "Session-Timeout = 600"))
                .isEqualTo(new Answer(200, "{\"sessions\":[]}"));
        assertThat(call("POST", "/coa/disconnect?user=bob", "")).isEqualTo(new Answer(200, "{\"sessions\":[]}"));
        assertThat(cluster.usersAsked).containsExactly(StoreSweepTest.userKey("alice"), StoreSweepTest.userKey("bob"));
    }

    @Test
    void aClusterThatDoesNotAnswerIs503AndAFailureIs500() throws Exception {
        cluster.fillRing();
        api = new CoaApi(service(cluster.queries), TOKEN);
        assertThat(call("POST", "/coa/disconnect?user=alice", ""))
                .isEqualTo(new Answer(503, "{\"error\":\"the cluster did not answer: query ring full\"}"));
        api.close();

        api = new CoaApi(service(null), TOKEN); // a service that fails unexpectedly
        Answer failed = call("POST", "/coa/disconnect?user=alice", "");
        assertThat(failed.status()).isEqualTo(500);
        assertThat(failed.body()).startsWith("{\"error\":\"java.lang.NullPointerException");
    }

    @Test
    void requestsWaitingForTheClusterOrTheirNasAreAnsweredSideBySide() throws Exception {
        api = new CoaApi(service(cluster.queries), TOKEN);
        cluster.pause(); // every query waits in the ring, as a request waits for a slow NAS
        List<Exchange> waiting = new java.util.ArrayList<>();
        for (int i = 0; i < 6; i++) {
            Exchange e = new Exchange("POST", "/coa/disconnect?user=u" + i, TOKEN, "");
            api.handle(e);
            waiting.add(e);
        }
        io.radiusward.testing.Await.until(
                java.time.Duration.ofSeconds(5),
                "six queries in the ring at once",
                () -> cluster.queries.requests().size() >= 6 * 32);
        cluster.resume();
        for (Exchange e : waiting) {
            assertThat(e.answer.get(10, TimeUnit.SECONDS).status()).isEqualTo(200);
        }
        assertThat(cluster.usersAsked).hasSize(6);
    }

    @Test
    void pastTheLimitOfWaitingRequestsOneIsTurnedAwayAtOnce() throws Exception {
        api = new CoaApi(service(cluster.queries), ApiTokens.single(TOKEN), 2);
        cluster.pause();
        Exchange first = new Exchange("POST", "/coa/disconnect?user=a", TOKEN, "");
        Exchange second = new Exchange("POST", "/coa/disconnect?user=b", TOKEN, "");
        api.handle(first);
        api.handle(second);
        assertThat(call("POST", "/coa/disconnect?user=c", ""))
                .as("the limit reached: busy, not queued behind the others")
                .isEqualTo(new Answer(503, "{\"error\":\"busy: 2 requests wait for their NAS already; try again\"}"));
        cluster.resume();
        assertThat(first.answer.get(10, TimeUnit.SECONDS).status()).isEqualTo(200);
        assertThat(second.answer.get(10, TimeUnit.SECONDS).status()).isEqualTo(200);
        assertThat(call("POST", "/coa/disconnect?user=d", "").status())
                .as("room again")
                .isEqualTo(200);
    }

    @Test
    void aClientGoneBeforeTheAnswerDoesNotStopTheApi() throws Exception {
        api = new CoaApi(service(cluster.queries), TOKEN);
        CompletableFuture<Void> tried = new CompletableFuture<>();
        Exchange gone = new Exchange("POST", "/coa/update?user=alice", TOKEN, "") {
            @Override
            public void sendResponseHeaders(int rCode, long responseLength) throws IOException {
                tried.complete(null);
                throw new IOException("connection reset");
            }
        };
        api.handle(gone);
        tried.get(10, TimeUnit.SECONDS);
        assertThat(gone.answer).as("nothing was answered").isNotDone();
        for (int i = 0; i < 4; i++) { // more than the API's threads: none was lost
            assertThat(call("POST", "/coa/disconnect?user=bob", "").status()).isEqualTo(200);
        }
    }

    @Test
    void resultsCarryTheErrorCauseOfANak() {
        assertThat(CoaApi.json(List.of(
                        new CoaService.SessionResult("ap", "s-1", "alice", DynamicAuthorization.Outcome.NAK, 503),
                        new CoaService.SessionResult(null, "s-2", null, DynamicAuthorization.Outcome.ACK, 0))))
                .isEqualTo("{\"sessions\":["
                        + "{\"nas\":\"ap\",\"session\":\"s-1\",\"user\":\"alice\",\"result\":\"nak\",\"errorCause\":503},"
                        + "{\"nas\":null,\"session\":\"s-2\",\"user\":null,\"result\":\"ack\"}]}");
        assertThat(CoaApi.json(List.of())).isEqualTo("{\"sessions\":[]}");
    }
}
