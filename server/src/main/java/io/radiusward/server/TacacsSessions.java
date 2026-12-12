/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import org.agrona.DirectBuffer;

/**
 * The sessions of one TACACS+ connection (RFC 8907 §4.3, §5, §6, §7): logins waiting for the user to type a name or
 * password, logins and authorization requests the workers are deciding, and accounting records waiting for the
 * cluster's commit. A fixed table, one slot per session, allocated
 * with the connection: the session id, where it stands, the last sequence number, and the user, port
 * and remote address of its START, kept for an interactive login's later rounds. Each slot has a generation, so a
 * late reply for a session that has gone is not taken for the next one in its slot. Used on the agent's thread only.
 */
final class TacacsSessions {

    static final int FREE = 0;
    /** Asked for a user name (GETUSER): the next packet is a CONTINUE with it. */
    static final int AWAIT_USER = 1;
    /** Asked for a password (GETPASS): the next packet is a CONTINUE with it. */
    static final int AWAIT_PASS = 2;
    /** Its Access-Request is with the workers; the answer comes from the auth agent. */
    static final int IN_FLIGHT = 3;

    /**
     * Asked for data (GETDATA) after the workers answered with an Access-Challenge, a one-time code (ADR 0053): the
     * next packet is a CONTINUE with it, sent to the workers with the challenge's State.
     */
    static final int AWAIT_DATA = 4;

    /** A TACACS+ user, port or remote address field: its length is one byte. */
    private static final int FIELD = 255;

    /** The longest RADIUS State (RFC 2865 §5.24): one attribute's value. */
    private static final int MAX_RADIUS_STATE = 253;

    private final int[] id;
    private final int[] type;
    private final int[] pending;
    private final int[] state;
    private final int[] sequence;
    private final int[] generation;
    private final long[] since;
    private final int[] minorVersion;
    private final int[] privilegeLevel;
    private final boolean[] enable;
    final byte[][] user;
    final int[] userLength;
    final byte[][] port;
    final int[] portLength;
    final byte[][] remote;
    final int[] remoteLength;
    /** The login's authentication type (ASCII, PAP, CHAP, MS-CHAP): only ASCII can be asked for more. */
    final int[] loginType;
    /** The State of the workers' Access-Challenge, returned with the CONTINUE that answers it. */
    final byte[][] radiusState;

    final int[] radiusStateLength;
    private int open;

    TacacsSessions(int capacity) {
        id = new int[capacity];
        type = new int[capacity];
        pending = new int[capacity];
        state = new int[capacity];
        sequence = new int[capacity];
        generation = new int[capacity];
        since = new long[capacity];
        minorVersion = new int[capacity];
        privilegeLevel = new int[capacity];
        enable = new boolean[capacity];
        user = new byte[capacity][FIELD];
        userLength = new int[capacity];
        port = new byte[capacity][FIELD];
        portLength = new int[capacity];
        remote = new byte[capacity][FIELD];
        remoteLength = new int[capacity];
        loginType = new int[capacity];
        radiusState = new byte[capacity][MAX_RADIUS_STATE];
        radiusStateLength = new int[capacity];
    }

    int capacity() {
        return id.length;
    }

    /** Sessions open on the connection. */
    int open() {
        return open;
    }

    /** The slot of a session id; -1 when it has none. */
    int find(int sessionId) {
        for (int s = 0; s < id.length; s++) {
            if (state[s] != FREE && id[s] == sessionId) {
                return s;
            }
        }
        return -1;
    }

    /**
     * A new session in a free slot, with the fields of its START; -1 when every slot is taken.
     *
     * @param service the packet type of the session: authentication or authorization (RFC 8907 §4.1)
     * @param enable an {@code enable} request (TAC_PLUS_AUTHEN_SVC_ENABLE): its credential is the privilege level's
     */
    int start(int sessionId, int service, int minor, int privilege, boolean enable, long now) {
        for (int s = 0; s < id.length; s++) {
            if (state[s] == FREE) {
                id[s] = sessionId;
                type[s] = service;
                pending[s] = -1;
                state[s] = IN_FLIGHT; // set by the caller to what it waits for
                minorVersion[s] = minor;
                privilegeLevel[s] = privilege;
                this.enable[s] = enable;
                since[s] = now;
                userLength[s] = 0;
                portLength[s] = 0;
                remoteLength[s] = 0;
                loginType[s] = 0;
                radiusStateLength[s] = 0;
                open++;
                return s;
            }
        }
        return -1;
    }

    /** Copies a field of the START (at most 255 bytes by its length field) into the session. */
    static int copy(DirectBuffer from, int offset, int length, byte[] to) {
        from.getBytes(offset, to, 0, length);
        return length;
    }

    /**
     * What the session waits for now and since when, with its last sequence number: the server's prompt while it
     * waits for the user (the next packet is that plus one), the device's packet while in flight (the reply is that
     * plus one).
     */
    void waitFor(int s, int what, int lastSequence, long now) {
        state[s] = what;
        sequence[s] = lastSequence;
        since[s] = now;
    }

    /** Ends a session: its slot is free, and its next session has the next generation. */
    void end(int s) {
        if (state[s] != FREE) {
            state[s] = FREE;
            generation[s] = (generation[s] + 1) & 0xFF;
            open--;
        }
    }

    int id(int s) {
        return id[s];
    }

    /** The slot of the session's accounting command in {@link TacacsAccountingPending}; -1 without one. */
    int pending(int s) {
        return pending[s];
    }

    void pending(int s, int slot) {
        pending[s] = slot;
    }

    /** The session's packet type: authentication, authorization or accounting. */
    int type(int s) {
        return type[s];
    }

    int state(int s) {
        return state[s];
    }

    int sequence(int s) {
        return sequence[s];
    }

    int generation(int s) {
        return generation[s];
    }

    long since(int s) {
        return since[s];
    }

    int minorVersion(int s) {
        return minorVersion[s];
    }

    int privilegeLevel(int s) {
        return privilegeLevel[s];
    }

    boolean enable(int s) {
        return enable[s];
    }
}
