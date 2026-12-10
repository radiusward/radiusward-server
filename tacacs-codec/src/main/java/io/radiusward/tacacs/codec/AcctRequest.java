/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

/**
 * An accounting REQUEST (RFC 8907 §7.1): a START, STOP or WATCHDOG record of a session or command, keyed by its
 * {@code task_id} argument.
 */
public final class AcctRequest extends ServiceRequest {

    public AcctRequest() {
        super(1);
    }

    public int flags() {
        return u8(0);
    }

    public boolean start() {
        return (flags() & Tacacs.ACCT_FLAG_START) != 0;
    }

    public boolean stop() {
        return (flags() & Tacacs.ACCT_FLAG_STOP) != 0;
    }

    public boolean watchdog() {
        return (flags() & Tacacs.ACCT_FLAG_WATCHDOG) != 0;
    }
}
