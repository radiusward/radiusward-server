/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

/** Why a TACACS+ packet or body cannot be used; a peer that sends one is disconnected, never answered with a guess. */
public enum TacacsStatus {
    OK,
    /** Fewer than the 12 header bytes. */
    TOO_SHORT,
    /** A major version other than 0xC, or a minor version other than 0 or 1. */
    BAD_VERSION,
    /** A type other than authentication, authorization and accounting. */
    BAD_TYPE,
    /** A sequence number of the wrong parity: odd from the client, even from the server, never 0. */
    BAD_SEQUENCE,
    /** A body longer than the configured maximum. */
    TOO_LONG,
    /** The length field promises more bytes than arrived. */
    TRUNCATED,
    /** The body's fields do not add up to its length: too short for its fixed part, or longer or shorter than them. */
    MALFORMED_BODY,
    /** An argument without {@code =} or {@code *}, or with an empty name. */
    BAD_ARGUMENT
}
