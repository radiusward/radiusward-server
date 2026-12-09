/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.eap;

import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * The MILENAGE algorithm set (3GPP TS 35.206) with which an authentication centre and a USIM compute the same vectors
 * from the subscriber key K and the operator variant OPc (ADR 0061), and GSM-MILENAGE (TS 55.205), its GSM triplets.
 * Written from the specification; checked against the test sets of TS 35.207/35.208.
 */
public final class Milenage {

    /** f1 rotation and constants (TS 35.206 §4.1): r1..r5 in bytes, c1..c5 in their last byte. */
    private static final int[] ROTATE = {8, 0, 4, 8, 12};

    private static final int[] CONSTANT = {0, 1, 2, 4, 8};

    private final Cipher aes;
    private final byte[] opc;

    /**
     * @param k the 16-byte subscriber key
     * @param opc the 16-byte OPc ({@link #opc} derives it from OP)
     */
    public Milenage(byte[] k, byte[] opc) {
        if (k.length != 16 || opc.length != 16) {
            throw new IllegalArgumentException("K and OPc are 16 bytes");
        }
        this.aes = aes(k);
        this.opc = opc.clone();
    }

    /**
     * Zeroes this instance's copy of OPc. The AES key schedule lives inside the JCE cipher, which has no way to clear
     * it; it goes with the instance.
     */
    public void erase() {
        java.util.Arrays.fill(opc, (byte) 0);
    }

    /** OPc = E_K(OP) ⊕ OP. */
    public static byte[] opc(byte[] k, byte[] op) {
        byte[] out = encrypt(aes(k), op);
        xor(out, op);
        return out;
    }

    /** A UMTS vector for a challenge: RES, CK, IK and AK (f2–f5), plus f5* for resynchronisation. */
    public record Quintet(byte[] res, byte[] ck, byte[] ik, byte[] ak, byte[] akStar) {}

    /** f2, f3, f4, f5 and f5* for {@code rand}. */
    public Quintet f2345(byte[] rand) {
        byte[] temp = temp(rand);
        byte[] out2 = out(temp, 1);
        byte[] out3 = out(temp, 2);
        byte[] out4 = out(temp, 3);
        byte[] out5 = out(temp, 4);
        return new Quintet(
                java.util.Arrays.copyOfRange(out2, 8, 16),
                out3,
                out4,
                java.util.Arrays.copyOfRange(out2, 0, 6),
                java.util.Arrays.copyOfRange(out5, 0, 6));
    }

    /**
     * f1 and f1*: the network authentication code MAC-A (bytes 0–7) and the resynchronisation code MAC-S (8–15) over
     * SQN and AMF.
     */
    public byte[] f1(byte[] rand, byte[] sqn, byte[] amf) {
        if (sqn.length != 6 || amf.length != 2) {
            throw new IllegalArgumentException("SQN is 6 bytes, AMF 2");
        }
        byte[] temp = temp(rand);
        byte[] in1 = new byte[16];
        System.arraycopy(sqn, 0, in1, 0, 6);
        System.arraycopy(amf, 0, in1, 6, 2);
        System.arraycopy(in1, 0, in1, 8, 8);
        xor(in1, opc);
        byte[] x = rotate(in1, ROTATE[0]);
        xor(x, temp);
        x[15] ^= (byte) CONSTANT[0];
        byte[] out1 = encrypt(aes, x);
        xor(out1, opc);
        return out1;
    }

    /** AUTN = SQN ⊕ AK ‖ AMF ‖ MAC-A (TS 33.102 §6.3.2). */
    public byte[] autn(byte[] rand, byte[] sqn, byte[] amf) {
        byte[] ak = f2345(rand).ak();
        byte[] mac = f1(rand, sqn, amf);
        byte[] autn = new byte[16];
        for (int i = 0; i < 6; i++) {
            autn[i] = (byte) (sqn[i] ^ ak[i]);
        }
        System.arraycopy(amf, 0, autn, 6, 2);
        System.arraycopy(mac, 0, autn, 8, 8);
        return autn;
    }

    /**
     * The USIM's side of {@link #autn}: the SQN the network sent, or {@code null} if MAC-A does not verify, that is
     * if the challenge did not come from a network that knows this card's key (TS 33.102 §6.3.3).
     */
    public byte[] verifyAutn(byte[] rand, byte[] autn) {
        if (autn.length != 16) {
            return null;
        }
        byte[] ak = f2345(rand).ak();
        byte[] sqn = new byte[6];
        for (int i = 0; i < 6; i++) {
            sqn[i] = (byte) (autn[i] ^ ak[i]);
        }
        byte[] macA = java.util.Arrays.copyOfRange(f1(rand, sqn, java.util.Arrays.copyOfRange(autn, 6, 8)), 0, 8);
        return java.security.MessageDigest.isEqual(macA, java.util.Arrays.copyOfRange(autn, 8, 16)) ? sqn : null;
    }

    /**
     * The USIM's side of {@link #resync}: AUTS = SQN_MS ⊕ AK* ‖ MAC-S, the card's own SQN concealed and signed so the
     * network can resume from it (TS 33.102 §6.3.5; the AMF of MAC-S is zero).
     */
    public byte[] auts(byte[] rand, byte[] sqnMs) {
        byte[] akStar = f2345(rand).akStar();
        byte[] auts = new byte[14];
        for (int i = 0; i < 6; i++) {
            auts[i] = (byte) (sqnMs[i] ^ akStar[i]);
        }
        System.arraycopy(f1(rand, sqnMs, new byte[2]), 8, auts, 6, 8);
        return auts;
    }

    /**
     * The SQN of a USIM that rejected a challenge as out of step, from its AUTS = SQN_MS ⊕ AK* ‖ MAC-S, or
     * {@code null} if MAC-S does not verify (TS 33.102 §6.3.5; the AMF of the check is zero).
     */
    public byte[] resync(byte[] rand, byte[] auts) {
        if (auts.length != 14) {
            return null;
        }
        byte[] akStar = f2345(rand).akStar();
        byte[] sqnMs = new byte[6];
        for (int i = 0; i < 6; i++) {
            sqnMs[i] = (byte) (auts[i] ^ akStar[i]);
        }
        byte[] macS = java.util.Arrays.copyOfRange(f1(rand, sqnMs, new byte[2]), 8, 16);
        return java.security.MessageDigest.isEqual(macS, java.util.Arrays.copyOfRange(auts, 6, 14)) ? sqnMs : null;
    }

    /** A GSM triplet's SRES (4 bytes) and Kc (8 bytes). */
    public record Triplet(byte[] rand, byte[] sres, byte[] kc) {}

    /** GSM-MILENAGE (TS 55.205, conversion functions c2 and c3 of TS 33.102): SRES and Kc for {@code rand}. */
    public Triplet gsm(byte[] rand) {
        Quintet q = f2345(rand);
        byte[] sres = new byte[4];
        for (int i = 0; i < 4; i++) {
            sres[i] = (byte) (q.res()[i] ^ q.res()[i + 4]);
        }
        byte[] kc = new byte[8];
        for (int i = 0; i < 8; i++) {
            kc[i] = (byte) (q.ck()[i] ^ q.ck()[i + 8] ^ q.ik()[i] ^ q.ik()[i + 8]);
        }
        return new Triplet(rand.clone(), sres, kc);
    }

    private byte[] temp(byte[] rand) {
        if (rand.length != 16) {
            throw new IllegalArgumentException("RAND is 16 bytes");
        }
        byte[] x = rand.clone();
        xor(x, opc);
        return encrypt(aes, x);
    }

    /** OUT_n = E_K(rot(TEMP ⊕ OPc, r_n) ⊕ c_n) ⊕ OPc for n = 2..5 ({@code index} 1..4). */
    private byte[] out(byte[] temp, int index) {
        byte[] x = temp.clone();
        xor(x, opc);
        x = rotate(x, ROTATE[index]);
        x[15] ^= (byte) CONSTANT[index];
        byte[] out = encrypt(aes, x);
        xor(out, opc);
        return out;
    }

    private static byte[] rotate(byte[] x, int bytes) {
        byte[] out = new byte[16];
        for (int i = 0; i < 16; i++) {
            out[i] = x[(i + bytes) % 16];
        }
        return out;
    }

    private static void xor(byte[] into, byte[] with) {
        for (int i = 0; i < into.length; i++) {
            into[i] ^= with[i];
        }
    }

    private static Cipher aes(byte[] k) {
        try {
            Cipher c = Cipher.getInstance("AES/ECB/NoPadding"); // one block at a time, the MILENAGE kernel
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k, "AES"));
            return c;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] encrypt(Cipher aes, byte[] block) {
        try {
            return aes.doFinal(block);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
