"""Synthetic IPC fixture for offline geometry and independent QR decoding."""
import base64
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import threading
import time
import sys
import shutil
import clients as c

root = c.root
account = "alice"
profile = {}
scenario = ""
phase = 0
calls = []


def row(n):
    return dict(uid=1001+n, user="alice" if not n else f"demo{n}", state="Confirmed",
                generation=1, revision=2, instance="a"*32, binding="Local")


def respond(j):
    global phase
    assert j["command"] == "mfa_v2"
    op = j["operation"]
    calls.append(op)
    if op == "status":
        released = scenario not in ("partial", "issue")
        return dict(desired="DISABLE" if released else "ENABLE", profile=profile,
                    lifecycle="Released" if released else "Partial" if scenario == "partial" else "Applied",
                    generation=0 if released else 1, system=not released, ssh=False,
                    available=scenario != "partial", editable=released)
    if op == "list":
        entries = []
        if scenario == "stale":
            entries = [row(0)]
        if scenario == "table":
            entries = [row(i) for i in range(100)]
            entries[1].update(binding="Orphan")
            entries[2] = dict(uid=1003, state="ReceiptOnly")
            entries[3].update(state="Grant", grant=17, expires=1900000000, remaining=3)
        if scenario == "issue" and "token-issue" in calls and "token-revoke" not in calls:
            entries = [dict(row(1),user="bob",state="Grant",grant=12,expires=1900003600,remaining=3)]
        if scenario == "fido" and phase:
            entries = [dict(row(0), keys=["a"*64, "b"*64][:phase])]
        return dict(entries=entries)
    if op == "resolve":
        return dict(user=j["user"], uid=1002 if j["user"] == "bob" else 1001)
    if op in ("create", "add-key", "replace"):
        if scenario in ("fido","lost","finalizing"):
            return dict(state="Working", ticket="a"*64)
        n = dict(SHA1=20, SHA256=32, SHA512=64)[profile["algorithm"]]
        extra = dict(counter=0) if profile["provider"] == "HOTP" else {}
        return dict(state="Pending", ticket="a"*64, seed_hex="00"*n, user=account, uid=1001,
                    issuer="Demo", profile=profile, **extra)
    if op == "poll":
        if calls[-2] == "confirm":
            phase = min(phase+1, 2)
            return dict(state="Confirmed")
        time.sleep(.2)
        return dict(state="Pending")
    if op == "confirm":
        return dict(state="Working")
    if op == "remove-key":
        phase = 1
    if op == "token-issue":
        return dict(token="A"*32, current=True, state="Active", issued=1900000000,
                    expires=1900003600, grant=12, remaining=3)
    if op == "token-status":
        return dict(current=False, state="Missing")
    return {}


def serve(sock):
    while True:
        conn, _ = sock.accept()
        with conn:
            data = respond(json.loads(conn.recv(65536)))
            op=calls[-1]
            if op=="confirm" and scenario=="lost":
                continue
            if op=="revoke" and scenario=="stale":
                data=dict(ok=False, message="Stale")
            if op=="cancel" and scenario=="finalizing":
                data=dict(ok=False, message="Finalizing")
            reply = json.dumps(dict(dict(api_version=1, ok=True, message=""), **data)).encode()
            conn.sendall(struct.pack("!4I", 0x464943, len(reply), 0, len(reply))+reply)


def run(directory):
    global account, profile, scenario
    root.mkdir()
    c.path.parent.mkdir()
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    sock.bind(str(c.path))
    sock.listen()
    threading.Thread(target=serve, args=(sock,), daemon=True).start()
    try:
        for alg, digits, period in [(a, d, p) for a in ("SHA1", "SHA256", "SHA512")
                                    for d in (6, 8) for p in (30, 60)] + [("SHA1", d, 0) for d in (6, 8)]:
            hotp = not period
            scenario = "demo"
            account = "alice" if alg != "SHA512" else "u"*128
            os.environ["DEMO_ACCOUNT"] = account
            extra = dict(lookahead=3) if hotp else dict(period=period, window=1)
            profile = dict(provider="HOTP" if hotp else "TOTP", algorithm=alg, digits=digits,
                           disallow_reuse=True, limit=3, interval=60, **extra)
            length = dict(SHA1=20, SHA256=32, SHA512=64)[alg]
            key = base64.b32encode(bytes(length)).decode().rstrip("=")
            expected = (f'otpauth://{profile["provider"].lower()}/Demo:{account}?secret={key}'
                        f'&issuer=Demo&algorithm={alg}&digits={digits}&' +
                        ("counter=0" if hotp else f"period={period}")).encode()
            c.tty(hotp=hotp, cancel=True, account=account, expected=expected, directory=directory)
            c.panel("demo", False, directory)
            assert c.decode((directory/"otp.png").read_bytes()) == expected
            print(alg, digits, period, "decoded twice", flush=True)
        for scenario in ("profiles", "partial", "issue", "fido", "stale", "lost", "finalizing", "table"):
            saved = profile
            calls.clear()
            if scenario in ("fido", "lost", "finalizing"):
                profile = dict(provider="FIDO")
            c.panel(scenario, False, directory)
            if scenario in ("lost","stale","finalizing"):
                assert calls[-1]=="list"
                assert calls.count("revoke" if scenario=="stale" else "confirm")==1
            profile = saved
        scenario = "demo"
        for style in ("Fusion", "Windows"):
            os.environ.update(LC_ALL="ru_RU.UTF-8", QT_SCALE_FACTOR="1.25", QT_STYLE_OVERRIDE=style)
            ru = directory/style
            ru.mkdir(exist_ok=True)
            c.panel("profiles", False, ru)
            c.panel("demo", False, ru)
            assert c.decode((ru/"otp.png").read_bytes()) == expected
    finally:
        shutil.rmtree(root)


if __name__ == "__main__":
    if len(sys.argv) > 4:
        run(Path(sys.argv[4]))
    else:
        with tempfile.TemporaryDirectory() as tmp:
            run(Path(tmp))
