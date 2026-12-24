/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.auth.Md4;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * The two password hashes the users API writes (ADR 0083), with the code that verifies them: {@code NT-Password} for
 * PEAP/MS-CHAPv2, PAP and TACACS+, and bcrypt in {@code Crypt-Password} for PAP, TTLS-PAP and TACACS+ alone.
 */
final class PasswordHashes {

    /** The bcrypt cost written: about 0.25 s of one core, well under {@code auth.bcrypt.max.cost}. */
    static final int BCRYPT_COST = 12;

    /** Generated passwords: no 0/O, 1/l/I, so they can be read out. */
    private static final String ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private static final SecureRandom RANDOM = new SecureRandom();

    private PasswordHashes() {}

    /** The NT hash: MD4 over the password in UTF-16LE, as 32 upper-case hex digits. */
    static String nt(String password) {
        return HexFormat.of().withUpperCase().formatHex(Md4.digest(password.getBytes(StandardCharsets.UTF_16LE)));
    }

    /** A bcrypt hash at {@link #BCRYPT_COST}. */
    static String bcrypt(String password) {
        return BCrypt.create(password.getBytes(StandardCharsets.UTF_8), BCRYPT_COST, RANDOM);
    }

    /** A password of 16 characters from 57 (about 93 bits), in four groups of four: {@code cR7v-Lq2e-Mx9t-Hn4p}. */
    static String generate() {
        StringBuilder out = new StringBuilder(19);
        for (int i = 0; i < 16; i++) {
            if (i > 0 && i % 4 == 0) {
                out.append('-');
            }
            out.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
        }
        return out.toString();
    }
}
