# Copyright 2026 The radiusward Authors
# SPDX-License-Identifier: Apache-2.0
"""One plain TACACS+ request with Ansible's tacacs_plus, an independent client of radiusward's tests (never for
production). Prints the answer's status, then its arguments, one per line.

    tacplus --host h --port 49 --key k pap|chap|ascii alice secret
    tacplus --host h --port 49 --key k author alice service=shell cmd=show
    tacplus --host h --port 49 --key k acct start|stop|watchdog alice task_id=1 service=shell
"""
import argparse
import sys

from tacacs_plus.client import TACACSClient
from tacacs_plus.flags import (
    TAC_PLUS_ACCT_FLAG_START,
    TAC_PLUS_ACCT_FLAG_STOP,
    TAC_PLUS_ACCT_FLAG_WATCHDOG,
    TAC_PLUS_AUTHEN_TYPE_ASCII,
    TAC_PLUS_AUTHEN_TYPE_CHAP,
    TAC_PLUS_AUTHEN_TYPE_PAP,
)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, default=49)
    p.add_argument("--key", required=True)
    p.add_argument("action", choices=["pap", "chap", "ascii", "author", "acct"])
    p.add_argument("rest", nargs="+")
    a = p.parse_args()
    client = TACACSClient(a.host, a.port, a.key, timeout=10)
    if a.action in ("pap", "chap", "ascii"):
        kind = {"pap": TAC_PLUS_AUTHEN_TYPE_PAP, "chap": TAC_PLUS_AUTHEN_TYPE_CHAP,
                "ascii": TAC_PLUS_AUTHEN_TYPE_ASCII}[a.action]
        # CHAP: the device's PPP id and challenge, fixed; the library hashes them with the password (RFC 1994)
        chap = {"chap_ppp_id": "7", "chap_challenge": "radiusward-chap!"} if a.action == "chap" else {}
        reply = client.authenticate(a.rest[0], a.rest[1], authen_type=kind, **chap)
        print("PASS" if reply.valid else "FAIL" if reply.invalid else "ERROR")
    elif a.action == "author":
        reply = client.authorize(a.rest[0], arguments=[x.encode() for x in a.rest[1:]])
        print({1: "PASS_ADD", 2: "PASS_REPL", 0x10: "FAIL", 0x11: "ERROR"}.get(reply.status, "status %d" % reply.status))
        for arg in reply.arguments:
            print(arg.decode() if isinstance(arg, bytes) else arg)
    else:
        flags = {"start": TAC_PLUS_ACCT_FLAG_START, "stop": TAC_PLUS_ACCT_FLAG_STOP,
                 "watchdog": TAC_PLUS_ACCT_FLAG_WATCHDOG}[a.rest[0]]
        reply = client.account(a.rest[1], flags, arguments=[x.encode() for x in a.rest[2:]])
        print("SUCCESS" if reply.valid else "ERROR")


if __name__ == "__main__":
    sys.exit(main())
