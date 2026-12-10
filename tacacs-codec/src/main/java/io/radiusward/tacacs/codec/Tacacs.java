/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

/** The numbers of TACACS+ (<a href="https://www.rfc-editor.org/rfc/rfc8907">RFC 8907</a>), by section. */
public final class Tacacs {

    private Tacacs() {}

    // ---- §4.1 the header ----------------------------------------------------------------------------------------

    public static final int HEADER_LENGTH = 12;
    public static final int MAJOR_VERSION = 0xC;
    public static final int MINOR_VERSION_DEFAULT = 0x0;
    /** Authentication with PAP, CHAP, MS-CHAPv1 and MS-CHAPv2 (§5.4.2), and its replies. */
    public static final int MINOR_VERSION_ONE = 0x1;

    public static final int TYPE_AUTHENTICATION = 0x01;
    public static final int TYPE_AUTHORIZATION = 0x02;
    public static final int TYPE_ACCOUNTING = 0x03;

    /** The body is not obfuscated: required over TLS (RFC 9887), never sent in clear otherwise. */
    public static final int FLAG_UNENCRYPTED = 0x01;

    public static final int FLAG_SINGLE_CONNECT = 0x04;

    // ---- §5.1 authentication START ------------------------------------------------------------------------------

    public static final int AUTHEN_LOGIN = 0x01;
    public static final int AUTHEN_CHPASS = 0x02;
    public static final int AUTHEN_SENDAUTH = 0x04;

    public static final int AUTHEN_TYPE_ASCII = 0x01;
    public static final int AUTHEN_TYPE_PAP = 0x02;
    public static final int AUTHEN_TYPE_CHAP = 0x03;
    public static final int AUTHEN_TYPE_MSCHAP = 0x05;
    public static final int AUTHEN_TYPE_MSCHAPV2 = 0x06;

    public static final int AUTHEN_SVC_NONE = 0x00;
    public static final int AUTHEN_SVC_LOGIN = 0x01;
    public static final int AUTHEN_SVC_ENABLE = 0x02;
    public static final int AUTHEN_SVC_PPP = 0x03;
    public static final int AUTHEN_SVC_PT = 0x05;
    public static final int AUTHEN_SVC_RCMD = 0x06;
    public static final int AUTHEN_SVC_X25 = 0x07;
    public static final int AUTHEN_SVC_NASI = 0x08;
    public static final int AUTHEN_SVC_FWPROXY = 0x09;

    // ---- §5.2 authentication REPLY, §5.3 CONTINUE ---------------------------------------------------------------

    public static final int AUTHEN_STATUS_PASS = 0x01;
    public static final int AUTHEN_STATUS_FAIL = 0x02;
    public static final int AUTHEN_STATUS_GETDATA = 0x03;
    public static final int AUTHEN_STATUS_GETUSER = 0x04;
    public static final int AUTHEN_STATUS_GETPASS = 0x05;
    public static final int AUTHEN_STATUS_RESTART = 0x06;
    public static final int AUTHEN_STATUS_ERROR = 0x07;
    public static final int AUTHEN_STATUS_FOLLOW = 0x21;

    /** The client should not echo what the user types (a password). */
    public static final int REPLY_FLAG_NOECHO = 0x01;

    public static final int CONTINUE_FLAG_ABORT = 0x01;

    // ---- §6 authorization ---------------------------------------------------------------------------------------

    public static final int AUTHEN_METH_NOT_SET = 0x00;
    public static final int AUTHEN_METH_NONE = 0x01;
    public static final int AUTHEN_METH_KRB5 = 0x02;
    public static final int AUTHEN_METH_LINE = 0x03;
    public static final int AUTHEN_METH_ENABLE = 0x04;
    public static final int AUTHEN_METH_LOCAL = 0x05;
    public static final int AUTHEN_METH_TACACSPLUS = 0x06;
    public static final int AUTHEN_METH_GUEST = 0x08;
    public static final int AUTHEN_METH_RADIUS = 0x10;
    public static final int AUTHEN_METH_KRB4 = 0x11;
    public static final int AUTHEN_METH_RCMD = 0x20;

    public static final int AUTHOR_STATUS_PASS_ADD = 0x01;
    public static final int AUTHOR_STATUS_PASS_REPL = 0x02;
    public static final int AUTHOR_STATUS_FAIL = 0x10;
    public static final int AUTHOR_STATUS_ERROR = 0x11;
    public static final int AUTHOR_STATUS_FOLLOW = 0x21;

    // ---- §7 accounting ------------------------------------------------------------------------------------------

    public static final int ACCT_FLAG_START = 0x02;
    public static final int ACCT_FLAG_STOP = 0x04;
    public static final int ACCT_FLAG_WATCHDOG = 0x08;

    public static final int ACCT_STATUS_SUCCESS = 0x01;
    public static final int ACCT_STATUS_ERROR = 0x02;
    public static final int ACCT_STATUS_FOLLOW = 0x21;

    // ---- §6.1 arguments -----------------------------------------------------------------------------------------

    /** {@code name=value}: an argument the receiver must act on. */
    public static final byte MANDATORY = '=';

    /** {@code name*value}: an argument the receiver may ignore. */
    public static final byte OPTIONAL = '*';

    /** At most 255 arguments: their count is one byte. */
    public static final int MAX_ARGUMENTS = 255;
}
