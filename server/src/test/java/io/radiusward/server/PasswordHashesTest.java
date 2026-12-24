/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import org.junit.jupiter.api.Test;

class PasswordHashesTest {

    @Test
    void theNtHashIsMd4OfTheUtf16Password() {
        // RFC 2759's example: "clientPass"
        assertThat(PasswordHashes.nt("clientPass")).isEqualTo("44EBBA8D5312B8D611474411F56989AE");
    }

    @Test
    void aBcryptHashIsVerifiedByTheVerifierAndSaltedEachTime() {
        String a = BCrypt.create("s3cret pässword".getBytes(StandardCharsets.UTF_8), 5, new SecureRandom());
        String b = BCrypt.create("s3cret pässword".getBytes(StandardCharsets.UTF_8), 5, new SecureRandom());
        assertThat(a).startsWith("$2b$05$").hasSize(60).isNotEqualTo(b);
        assertThat(BCrypt.supports(a)).isTrue();
        assertThat(BCrypt.verify("s3cret pässword".getBytes(StandardCharsets.UTF_8), a))
                .isTrue();
        assertThat(BCrypt.verify("s3cret password".getBytes(StandardCharsets.UTF_8), a))
                .isFalse();
        assertThat(PasswordHashes.bcrypt("x")).startsWith("$2b$12$");
    }

    @Test
    void theBase64OfBcryptGoesBothWays() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        assertThat(BCrypt.decode(BCrypt.encode(salt, 22), 16)).isEqualTo(salt);
        byte[] hash = new byte[23];
        new SecureRandom().nextBytes(hash);
        assertThat(BCrypt.decode(BCrypt.encode(hash, 31), 23)).isEqualTo(hash);
    }

    @Test
    void aGeneratedPasswordIsSixteenReadableCharacters() {
        String p = PasswordHashes.generate();
        assertThat(p).matches("[a-km-zA-HJ-NP-Z2-9]{4}(-[a-km-zA-HJ-NP-Z2-9]{4}){3}");
        assertThat(PasswordHashes.generate()).isNotEqualTo(p);
    }

    @Test
    void aHashMatchesThePublishedVectorForItsSalt() {
        // OpenBSD's vector: "U*U" at cost 5 with this salt; only the prefix differs ($2a$ there, $2b$ written)
        byte[] salt = BCrypt.decode("CCCCCCCCCCCCCCCCCCCCC.", 16);
        SecureRandom fixed = new SecureRandom() {
            @Override
            public void nextBytes(byte[] bytes) {
                System.arraycopy(salt, 0, bytes, 0, bytes.length);
            }
        };
        assertThat(BCrypt.create("U*U".getBytes(StandardCharsets.UTF_8), 5, fixed))
                .isEqualTo("$2b$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW");
    }
}
