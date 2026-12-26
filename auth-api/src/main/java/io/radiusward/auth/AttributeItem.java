/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.auth;

/**
 * One {@code attribute op value} row ({@code radcheck}, {@code radreply}, a users-file item).
 *
 * @param attribute dictionary name, e.g. {@code Session-Timeout}, {@code Cisco-AVPair}
 * @param op {@code :=}, {@code =}, {@code ==}, {@code +=}, {@code !=}, {@code =~}, {@code !~}, …
 * @param value the value as text, as the store holds it
 */
public record AttributeItem(String attribute, String op, String value) {

    /**
     * Whether this row holds a password or its hash, by its name ({@code NT-Password}, {@code Crypt-Password}, any
     * {@code …-Password}): what a store keeps when a user is changed without a new one, and what no API shows.
     */
    public boolean isPassword() {
        return attribute.regionMatches(true, Math.max(0, attribute.length() - 9), "-Password", 0, 9);
    }

    @Override
    public String toString() {
        // never print values: they may be passwords
        return attribute + " " + op + " …";
    }
}
