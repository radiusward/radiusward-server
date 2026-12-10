/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/** The bodies of RFC 8907 §5–§7: their layouts, written and read back, and every way they can be malformed. */
class TacacsBodiesTest {

    private final TacacsEncoder encoder = new TacacsEncoder();
    private final TacacsPacket packet = new TacacsPacket();
    private final UnsafeBuffer buffer = new UnsafeBuffer(new byte[2048]);

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    private static String s(DirectBuffer buffer, int offset, int length) {
        return buffer.getStringWithoutLengthAscii(offset, length);
    }

    private void request(int length) {
        assertThat(packet.wrapRequest(buffer, 0, length, 2048)).isEqualTo(TacacsStatus.OK);
    }

    private void reply(int length) {
        assertThat(packet.wrapReply(buffer, 0, length, 2048)).isEqualTo(TacacsStatus.OK);
    }

    @Test
    void anAuthenticationStartIsLaidOutAsSection51DrawsIt() {
        byte[] expected = {
            (byte) 0xC1,
            0x01,
            0x01,
            0x00,
            0x00,
            0x00,
            0x00,
            0x2A,
            0x00,
            0x00,
            0x00,
            0x18, // header: body 24 bytes
            0x01,
            0x01,
            0x02,
            0x01, // LOGIN, priv 1, PAP, service LOGIN
            0x05,
            0x04,
            0x06,
            0x01, // user, port, rem_addr and data lengths
            'a',
            'l',
            'i',
            'c',
            'e',
            't',
            't',
            'y',
            '0',
            '1',
            '0',
            '.',
            '0',
            '.',
            '1',
            'x'
        };
        encoder.header(Tacacs.MINOR_VERSION_ONE, 1, 0, 42);
        int length = encoder.authenStart(
                buffer,
                0,
                Tacacs.AUTHEN_LOGIN,
                1,
                Tacacs.AUTHEN_TYPE_PAP,
                Tacacs.AUTHEN_SVC_LOGIN,
                b("alice"),
                b("tty0"),
                b("10.0.1"),
                b("x"));
        byte[] written = new byte[length];
        buffer.getBytes(0, written);
        assertThat(written).isEqualTo(expected);

        request(length);
        AuthenStart start = new AuthenStart();
        assertThat(start.wrap(buffer, packet.bodyOffset(), packet.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(start.action()).isEqualTo(Tacacs.AUTHEN_LOGIN);
        assertThat(start.privilegeLevel()).isEqualTo(1);
        assertThat(start.authenticationType()).isEqualTo(Tacacs.AUTHEN_TYPE_PAP);
        assertThat(start.authenticationService()).isEqualTo(Tacacs.AUTHEN_SVC_LOGIN);
        assertThat(start.expectedMinorVersion()).as("PAP: minor version 1").isEqualTo(1);
        assertThat(s(buffer, start.userOffset(), start.userLength())).isEqualTo("alice");
        assertThat(s(buffer, start.portOffset(), start.portLength())).isEqualTo("tty0");
        assertThat(s(buffer, start.remoteAddressOffset(), start.remoteAddressLength()))
                .isEqualTo("10.0.1");
        assertThat(s(buffer, start.dataOffset(), start.dataLength())).isEqualTo("x");
        assertThat(start.buffer()).isSameAs(buffer);
    }

    @Test
    void asciiLoginUsesMinorVersionZero() {
        encoder.header(0, 1, 0, 1);
        int length = encoder.authenStart(
                buffer,
                0,
                Tacacs.AUTHEN_LOGIN,
                0,
                Tacacs.AUTHEN_TYPE_ASCII,
                Tacacs.AUTHEN_SVC_LOGIN,
                null,
                null,
                null,
                null);
        request(length);
        AuthenStart start = new AuthenStart();
        assertThat(start.wrap(buffer, packet.bodyOffset(), packet.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(start.expectedMinorVersion()).isZero();
        assertThat(start.userLength()).isZero();
    }

    @Test
    void anAuthenticationReplyAndContinueRoundTrip() {
        encoder.header(0, 2, 0, 9);
        int length = encoder.authenReply(
                buffer, 0, Tacacs.AUTHEN_STATUS_GETPASS, Tacacs.REPLY_FLAG_NOECHO, b("Password: "), null);
        reply(length);
        AuthenReply r = new AuthenReply();
        assertThat(r.wrap(buffer, packet.bodyOffset(), packet.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(r.status()).isEqualTo(Tacacs.AUTHEN_STATUS_GETPASS);
        assertThat(r.noEcho()).isTrue();
        assertThat(s(buffer, r.serverMessageOffset(), r.serverMessageLength())).isEqualTo("Password: ");
        assertThat(r.dataLength()).isZero();
        assertThat(r.dataOffset()).isEqualTo(r.serverMessageOffset() + 10);
        assertThat(r.buffer()).isSameAs(buffer);

        encoder.header(0, 3, 0, 9);
        length = encoder.authenContinue(buffer, 0, b("secret"), b("d"), false);
        request(length);
        AuthenContinue c = new AuthenContinue();
        assertThat(c.wrap(buffer, packet.bodyOffset(), packet.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(s(buffer, c.userMessageOffset(), c.userMessageLength())).isEqualTo("secret");
        assertThat(s(buffer, c.dataOffset(), c.dataLength())).isEqualTo("d");
        assertThat(c.abort()).isFalse();
        assertThat(c.buffer()).isSameAs(buffer);

        length = encoder.authenContinue(buffer, 0, null, null, true);
        request(length);
        assertThat(c.wrap(buffer, packet.bodyOffset(), packet.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(c.abort()).isTrue();
    }

    @Test
    void aReplyMessageIsTakenFromABufferAsItIs() {
        UnsafeBuffer message = new UnsafeBuffer(b("..account expired.."));
        encoder.header(1, 2, 0, 9);
        int length = encoder.authenReply(buffer, 0, Tacacs.AUTHEN_STATUS_FAIL, 0, message, 2, 15);
        reply(length);
        AuthenReply r = new AuthenReply();
        assertThat(r.wrap(buffer, packet.bodyOffset(), packet.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(r.status()).isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);
        assertThat(s(buffer, r.serverMessageOffset(), r.serverMessageLength())).isEqualTo("account expired");
        assertThat(r.dataLength()).isZero();
        assertThat(encoder.authenReply(buffer, 0, 1, 0, message, 0, 65536)).isEqualTo(-1);
        assertThat(encoder.authenReply(buffer, 0, 1, 0, message, 0, -1)).isEqualTo(-1);
    }

    @Test
    void anAuthorizationRequestCarriesItsArguments() {
        byte[][] args = {b("service=shell"), b("cmd=show"), b("cmd-arg=running-config"), b("timeout*30")};
        encoder.header(0, 1, Tacacs.FLAG_SINGLE_CONNECT, 77);
        int length = encoder.authorRequest(
                buffer,
                0,
                Tacacs.AUTHEN_METH_TACACSPLUS,
                15,
                Tacacs.AUTHEN_TYPE_ASCII,
                Tacacs.AUTHEN_SVC_LOGIN,
                b("alice"),
                b("tty1"),
                b("192.0.2.7"),
                args,
                4);
        request(length);
        AuthorRequest r = new AuthorRequest();
        assertThat(r.wrap(buffer, packet.bodyOffset(), packet.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(r.authenticationMethod()).isEqualTo(Tacacs.AUTHEN_METH_TACACSPLUS);
        assertThat(r.privilegeLevel()).isEqualTo(15);
        assertThat(r.authenticationType()).isEqualTo(Tacacs.AUTHEN_TYPE_ASCII);
        assertThat(r.authenticationService()).isEqualTo(Tacacs.AUTHEN_SVC_LOGIN);
        assertThat(s(buffer, r.userOffset(), r.userLength())).isEqualTo("alice");
        assertThat(s(buffer, r.portOffset(), r.portLength())).isEqualTo("tty1");
        assertThat(s(buffer, r.remoteAddressOffset(), r.remoteAddressLength())).isEqualTo("192.0.2.7");
        Arguments a = r.arguments();
        assertThat(a.count()).isEqualTo(4);
        assertThat(s(buffer, a.offset(0), a.length(0))).isEqualTo("service=shell");
        assertThat(a.nameLength(2)).isEqualTo("cmd-arg".length());
        assertThat(s(buffer, a.valueOffset(2), a.valueLength(2))).isEqualTo("running-config");
        assertThat(a.mandatory(1)).isTrue();
        assertThat(a.mandatory(3)).as("timeout*30 may be ignored").isFalse();
        assertThat(a.find(b("cmd"))).isEqualTo(1);
        assertThat(a.find(b("cmd-arg"))).isEqualTo(2);
        assertThat(a.find(b("priv-lvl"))).isEqualTo(-1);
        assertThat(a.nameIs(0, b("serv"))).as("a prefix is not the name").isFalse();
        assertThat(r.buffer()).isSameAs(buffer);
    }

    @Test
    void anAuthorizationResponseCarriesItsArgumentsAfterTheMessage() {
        byte[][] args = {b("priv-lvl=15"), b("timeout=600")};
        encoder.header(0, 2, 0, 77);
        int length = encoder.authorResponse(buffer, 0, Tacacs.AUTHOR_STATUS_PASS_ADD, args, 2, b("welcome"), b("x"));
        reply(length);
        AuthorResponse r = new AuthorResponse();
        assertThat(r.wrap(buffer, packet.bodyOffset(), packet.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(r.status()).isEqualTo(Tacacs.AUTHOR_STATUS_PASS_ADD);
        assertThat(s(buffer, r.serverMessageOffset(), r.serverMessageLength())).isEqualTo("welcome");
        assertThat(s(buffer, r.dataOffset(), r.dataLength())).isEqualTo("x");
        assertThat(r.arguments().count()).isEqualTo(2);
        assertThat(s(buffer, r.arguments().valueOffset(0), r.arguments().valueLength(0)))
                .isEqualTo("15");
        assertThat(r.buffer()).isSameAs(buffer);

        length = encoder.authorResponse(buffer, 0, Tacacs.AUTHOR_STATUS_FAIL, null, 0, null, null);
        reply(length);
        assertThat(r.wrap(buffer, packet.bodyOffset(), packet.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(r.status()).isEqualTo(Tacacs.AUTHOR_STATUS_FAIL);
        assertThat(r.arguments().count()).isZero();
    }

    @Test
    void anAccountingRequestAndReplyRoundTrip() {
        byte[][] args = {b("task_id=4321"), b("start_time=1765400000"), b("service=shell")};
        encoder.header(0, 1, 0, 5);
        int length = encoder.acctRequest(
                buffer,
                0,
                Tacacs.ACCT_FLAG_START,
                Tacacs.AUTHEN_METH_TACACSPLUS,
                1,
                Tacacs.AUTHEN_TYPE_ASCII,
                Tacacs.AUTHEN_SVC_LOGIN,
                b("bob"),
                b("vty0"),
                b("198.51.100.4"),
                args,
                3);
        request(length);
        AcctRequest r = new AcctRequest();
        assertThat(r.wrap(buffer, packet.bodyOffset(), packet.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(r.start()).isTrue();
        assertThat(r.stop()).isFalse();
        assertThat(r.watchdog()).isFalse();
        assertThat(r.authenticationMethod()).isEqualTo(Tacacs.AUTHEN_METH_TACACSPLUS);
        assertThat(s(buffer, r.userOffset(), r.userLength())).isEqualTo("bob");
        assertThat(s(buffer, r.remoteAddressOffset(), r.remoteAddressLength())).isEqualTo("198.51.100.4");
        int task = r.arguments().find(b("task_id"));
        assertThat(s(buffer, r.arguments().valueOffset(task), r.arguments().valueLength(task)))
                .isEqualTo("4321");

        length = encoder.acctRequest(
                buffer, 0, Tacacs.ACCT_FLAG_STOP | Tacacs.ACCT_FLAG_WATCHDOG, 0, 0, 0, 0, null, null, null, null, 0);
        request(length);
        assertThat(r.wrap(buffer, packet.bodyOffset(), packet.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(r.stop()).isTrue();
        assertThat(r.watchdog()).isTrue();

        encoder.header(0, 2, 0, 5);
        length = encoder.acctReply(buffer, 0, Tacacs.ACCT_STATUS_SUCCESS, b("recorded"), null);
        reply(length);
        AcctReply reply = new AcctReply();
        assertThat(reply.wrap(buffer, packet.bodyOffset(), packet.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(reply.status()).isEqualTo(Tacacs.ACCT_STATUS_SUCCESS);
        assertThat(s(buffer, reply.serverMessageOffset(), reply.serverMessageLength()))
                .isEqualTo("recorded");
        assertThat(reply.dataLength()).isZero();
        assertThat(reply.dataOffset()).isEqualTo(reply.serverMessageOffset() + 8);
        assertThat(reply.buffer()).isSameAs(buffer);
    }

    @Test
    void fieldsThatDoNotAddUpToTheBodyAreMalformed() {
        encoder.header(0, 1, 0, 1);
        int length = encoder.authenStart(
                buffer,
                0,
                Tacacs.AUTHEN_LOGIN,
                0,
                Tacacs.AUTHEN_TYPE_ASCII,
                Tacacs.AUTHEN_SVC_LOGIN,
                b("u"),
                null,
                null,
                null);
        AuthenStart start = new AuthenStart();
        assertThat(start.wrap(buffer, 12, length - 12 + 1)).as("a byte more").isEqualTo(TacacsStatus.MALFORMED_BODY);
        assertThat(start.wrap(buffer, 12, length - 12 - 1)).as("a byte less").isEqualTo(TacacsStatus.MALFORMED_BODY);
        assertThat(start.wrap(buffer, 12, 7)).as("shorter than its fixed part").isEqualTo(TacacsStatus.MALFORMED_BODY);
        assertThat(new AuthenReply().wrap(buffer, 12, 5)).isEqualTo(TacacsStatus.MALFORMED_BODY);
        assertThat(new AuthenContinue().wrap(buffer, 12, 4)).isEqualTo(TacacsStatus.MALFORMED_BODY);
        assertThat(new AcctReply().wrap(buffer, 12, 4)).isEqualTo(TacacsStatus.MALFORMED_BODY);
        assertThat(new AuthorRequest().wrap(buffer, 12, 7)).isEqualTo(TacacsStatus.MALFORMED_BODY);
        assertThat(new AcctRequest().wrap(buffer, 12, 8)).isEqualTo(TacacsStatus.MALFORMED_BODY);
        assertThat(new AuthorResponse().wrap(buffer, 12, 5)).isEqualTo(TacacsStatus.MALFORMED_BODY);

        byte[][] args = {b("service=shell")};
        length = encoder.authorRequest(buffer, 0, 0, 0, 0, 0, b("u"), null, null, args, 1);
        AuthorRequest r = new AuthorRequest();
        assertThat(r.wrap(buffer, 12, length - 12 - 1))
                .as("an argument past the end")
                .isEqualTo(TacacsStatus.MALFORMED_BODY);
        assertThat(r.wrap(buffer, 12, length - 12 + 1))
                .as("a byte after the arguments")
                .isEqualTo(TacacsStatus.MALFORMED_BODY);
        buffer.putByte(12 + 7, (byte) 200); // 200 argument lengths promised in a short body
        assertThat(r.wrap(buffer, 12, length - 12)).isEqualTo(TacacsStatus.MALFORMED_BODY);
        length = encoder.authorRequest(buffer, 0, 0, 0, 0, 0, b("a-long-user-name"), null, null, args, 1);
        assertThat(r.wrap(buffer, 12, 12)).as("the user runs past the end").isEqualTo(TacacsStatus.MALFORMED_BODY);

        length = encoder.authorResponse(buffer, 0, 1, args, 1, b("m"), null);
        AuthorResponse response = new AuthorResponse();
        assertThat(response.wrap(buffer, 12, length - 12 - 1)).isEqualTo(TacacsStatus.MALFORMED_BODY);
        assertThat(response.wrap(buffer, 12, length - 12 + 1)).isEqualTo(TacacsStatus.MALFORMED_BODY);
        assertThat(response.wrap(buffer, 12, 7))
                .as("the message runs past the end")
                .isEqualTo(TacacsStatus.MALFORMED_BODY);
    }

    @Test
    void argumentsNeedASeparatorAndAName() {
        AuthorRequest r = new AuthorRequest();
        for (String bad : new String[] {"service", "=shell", "*shell", ""}) {
            int length = encoder.header(0, 1, 0, 1)
                    .authorRequest(buffer, 0, 0, 0, 0, 0, null, null, null, new byte[][] {b(bad)}, 1);
            assertThat(r.wrap(buffer, 12, length - 12)).as("\"%s\"", bad).isEqualTo(TacacsStatus.BAD_ARGUMENT);
        }
        int length = encoder.authorResponse(buffer, 0, 1, new byte[][] {b("noseparator")}, 1, null, null);
        assertThat(new AuthorResponse().wrap(buffer, 12, length - 12)).isEqualTo(TacacsStatus.BAD_ARGUMENT);
        int ok = encoder.authorRequest(buffer, 0, 0, 0, 0, 0, null, null, null, new byte[][] {b("cmd=")}, 1);
        assertThat(r.wrap(buffer, 12, ok - 12)).as("an empty value is allowed").isEqualTo(TacacsStatus.OK);
        assertThat(r.arguments().valueLength(0)).isZero();
    }

    @Test
    void fieldsTooLongForTheirLengthFieldAreRefused() {
        byte[] long8 = new byte[256];
        byte[] long16 = new byte[65536];
        encoder.header(0, 1, 0, 1);
        UnsafeBuffer big = new UnsafeBuffer(new byte[1 << 18]);
        assertThat(encoder.authenStart(big, 0, 1, 0, 1, 1, long8, null, null, null))
                .isEqualTo(-1);
        assertThat(encoder.authenStart(big, 0, 1, 0, 1, 1, null, long8, null, null))
                .isEqualTo(-1);
        assertThat(encoder.authenStart(big, 0, 1, 0, 1, 1, null, null, long8, null))
                .isEqualTo(-1);
        assertThat(encoder.authenStart(big, 0, 1, 0, 1, 1, null, null, null, long8))
                .isEqualTo(-1);
        assertThat(encoder.authenReply(big, 0, 1, 0, long16, null)).isEqualTo(-1);
        assertThat(encoder.authenReply(big, 0, 1, 0, null, long16)).isEqualTo(-1);
        assertThat(encoder.authenContinue(big, 0, long16, null, false)).isEqualTo(-1);
        assertThat(encoder.authenContinue(big, 0, null, long16, false)).isEqualTo(-1);
        assertThat(encoder.acctReply(big, 0, 1, long16, null)).isEqualTo(-1);
        assertThat(encoder.acctReply(big, 0, 1, null, long16)).isEqualTo(-1);
        assertThat(encoder.authorRequest(big, 0, 0, 0, 0, 0, long8, null, null, null, 0))
                .isEqualTo(-1);
        assertThat(encoder.authorRequest(big, 0, 0, 0, 0, 0, null, null, null, new byte[][] {long8}, 1))
                .isEqualTo(-1);
        assertThat(encoder.authorRequest(big, 0, 0, 0, 0, 0, null, null, null, new byte[256][], 256))
                .as("more than 255 arguments")
                .isEqualTo(-1);
        assertThat(encoder.authorRequest(big, 0, 0, 0, 0, 0, null, null, null, null, 1))
                .as("a count without arguments")
                .isEqualTo(-1);
        assertThat(encoder.acctRequest(big, 0, 2, 0, 0, 0, 0, null, null, null, new byte[][] {long8}, 1))
                .isEqualTo(-1);
        assertThat(encoder.authorResponse(big, 0, 1, null, 0, long16, null)).isEqualTo(-1);
        assertThat(encoder.authorResponse(big, 0, 1, null, 0, null, long16)).isEqualTo(-1);
        assertThat(encoder.authorResponse(big, 0, 1, new byte[][] {long8}, 1, null, null))
                .isEqualTo(-1);
    }
}
