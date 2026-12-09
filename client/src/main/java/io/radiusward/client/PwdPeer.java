/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.client;

import io.radiusward.auth.Md4;
import io.radiusward.eap.EapPwdKeys;
import io.radiusward.eap.MsChap;
import io.radiusward.eap.P256;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * EAP-pwd (RFC 5931), group 19: the ID exchange as the server offers it, the Commit with the password element, and
 * the Confirm, the server's checked before the peer's goes out; the MSK as both sides derive it.
 */
final class PwdPeer {

    private static final int ID = 1;
    private static final int COMMIT = 2;
    private static final int CONFIRM = 3;
    private static final int PREP_MS = 1;

    private final EapLogin login;
    private byte[] serverId;
    private byte[] token;
    private byte[] preparedPassword;
    private EapPwdKeys.Commit own;
    private EapPwdKeys.PeerCommit server;
    private BigInteger k;

    PwdPeer(EapLogin login) {
        this.login = login;
    }

    boolean serverProved;
    byte[] msk;

    byte[] answer(byte[] request) {
        int exchange = request[0] & 0x3F;
        return switch (exchange) {
            case ID -> id(request);
            case COMMIT -> commit(request);
            case CONFIRM -> confirm(request);
            default -> throw new IllegalStateException("EAP-pwd: unknown exchange " + exchange);
        };
    }

    /** Group, random function, PRF, token and preparation as offered; then our identity. */
    private byte[] id(byte[] request) {
        int group = (request[1] & 0xFF) << 8 | (request[2] & 0xFF);
        if (group != 19) {
            throw new IllegalStateException("EAP-pwd: only group 19 is supported, the server offers " + group);
        }
        token = Arrays.copyOfRange(request, 5, 9);
        serverId = Arrays.copyOfRange(request, 10, request.length);
        preparedPassword = (request[9] & 0xFF) == PREP_MS
                ? Md4.digest(MsChap.ntHash(login.password))
                : login.password.getBytes(StandardCharsets.UTF_8);
        byte[] id = login.user.getBytes(StandardCharsets.UTF_8);
        byte[] d = new byte[1 + 9 + id.length];
        d[0] = ID;
        System.arraycopy(request, 1, d, 1, 9);
        System.arraycopy(id, 0, d, 10, id.length);
        return d;
    }

    /**
     * The server's commit checked as RFC 5931 §2.8.5.1 asks (element on the curve, scalar from 2 to r − 1), then ours,
     * and the shared secret.
     */
    private byte[] commit(byte[] request) {
        P256.Point pwe = EapPwdKeys.passwordElement(
                preparedPassword, serverId, login.user.getBytes(StandardCharsets.UTF_8), token);
        if (pwe == null) {
            throw new IllegalStateException("EAP-pwd: no password element");
        }
        server = request.length == 1 + EapPwdKeys.COMMIT_LENGTH ? EapPwdKeys.peerCommit(request, 1, null) : null;
        if (server == null) {
            throw new IllegalStateException(
                    "EAP-pwd: the server's commit is not valid (its element off the curve or its scalar out of range)");
        }
        own = EapPwdKeys.commit(pwe, EapBytes.RANDOM);
        if (own.scalar().equals(server.scalar()) && own.element().equals(server.element())) {
            throw new IllegalStateException("EAP-pwd: the server's commit reflects ours");
        }
        k = EapPwdKeys.sharedSecret(pwe, own, server);
        if (k == null) {
            throw new IllegalStateException("EAP-pwd: no shared secret (the point at infinity)");
        }
        byte[] d = new byte[1 + EapPwdKeys.COMMIT_LENGTH];
        d[0] = COMMIT;
        System.arraycopy(own.encode(), 0, d, 1, EapPwdKeys.COMMIT_LENGTH);
        return d;
    }

    /** The server's Confirm proves it knew the password; only then our own goes out. */
    private byte[] confirm(byte[] request) {
        byte[] serverConfirm = Arrays.copyOfRange(request, 1, request.length);
        byte[] expected = EapPwdKeys.confirm(k, server.element(), server.scalar(), own.element(), own.scalar());
        serverProved = MessageDigest.isEqual(expected, serverConfirm);
        if (!serverProved) {
            throw new IllegalStateException("the server's EAP-pwd Confirm does not verify");
        }
        byte[] confirm = EapPwdKeys.confirm(k, own.element(), own.scalar(), server.element(), server.scalar());
        msk = EapPwdKeys.msk(k, confirm, serverConfirm, own.scalar(), server.scalar());
        byte[] d = new byte[33];
        d[0] = CONFIRM;
        System.arraycopy(confirm, 0, d, 1, 32);
        return d;
    }
}
