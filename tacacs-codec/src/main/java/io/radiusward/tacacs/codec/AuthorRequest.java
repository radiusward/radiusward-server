/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

/**
 * An authorization REQUEST (RFC 8907 §6.1): may this user start this service or run this command, e.g.
 * {@code service=shell cmd=show cmd-arg=running-config}.
 */
public final class AuthorRequest extends ServiceRequest {

    public AuthorRequest() {
        super(0);
    }
}
