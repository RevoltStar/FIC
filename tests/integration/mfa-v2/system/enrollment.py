"""Native enrollment acceptance. Secrets stay within the test conversation."""
import base64
import hmac
from pathlib import Path
import re
import secrets
import struct
import subprocess as sp
import sys
import tempfile
import time

import vm
from vm import require

BOB = {"user": "bob", "uid": 1002}
TOKEN = b"Enrollment Token:"
CONFIRM = b"Enrollment confirmation code:"
KEY = b"Setup key:"
SESSION = b"FIC_SESSION uid=1002 loginuid=1002"


def pass_case(*ids):
    print(" ".join(ids) + " PASS", flush=True)


def send(guest, answer):
    time.sleep(.15)
    guest.terminal.sendall(answer if isinstance(answer, bytes) else answer.encode()+b"\r")


def primary(guest, *, valid=True, channel="serial"):
    guest.pending = b""
    guest.call("login", user="bob", channel=channel)
    guest.expect(b"Password:")
    send(guest, vm.password if valid else "wrong-primary")


def finish(guest, *, success=False, marker=b"Login incorrect", channel="serial"):
    prefix = guest.expect(SESSION if success else marker)
    require(success or b"FIC_SESSION" not in prefix+guest.pending, "unexpected session")
    outcome = guest.call("login-result", channel=channel)
    require(not success or outcome["exit"] == 0, "unprivileged shell exit")
    drain(guest)
    return prefix


def drain(guest):
    output, guest.pending = guest.pending, b""
    guest.terminal.setblocking(False)
    try:
        while chunk := guest.terminal.recv(4096):
            output += chunk
    except BlockingIOError:
        pass
    finally:
        guest.terminal.settimeout(20)
    return output


def status(guest):
    return guest.admin("token-status", **BOB)


def unused(guest, count):
    require(status(guest).get("remaining") == count, "unexpected Grant remaining")


def confirmed(guest):
    rows = guest.admin("list")["entries"]
    return next((row for row in rows if row["user"] == "bob" and row["state"] == "Confirmed"), None)


def committed(guest):
    require(confirmed(guest) is not None, "durable confirmation missing")
    reply = guest.admin("token-status", ok=False, **BOB)
    require(reply.get("message") == "Registered", "Grant still usable")


def retire(guest):
    row = confirmed(guest)
    require(row is not None, "durable confirmation missing")
    guest.admin("revoke", **{k: row[k] for k in ("user","uid","instance","revision")})


def issue(guest, *, uses=3):
    grant = guest.admin("token-issue", ttl=300, uses=uses, **BOB)
    audit(guest, token=grant["token"], grant_active=True)
    return grant


def begin(guest, grant, *, channel="serial"):
    primary(guest, channel=channel)
    guest.expect(TOKEN)
    send(guest, grant["token"])


def read_key(guest):
    prefix = guest.expect(CONFIRM)
    match = re.search(rb"Setup key: ([A-Z2-7]+)", prefix)
    require(match is not None, "missing manual provisioning")
    return match[1].decode()


def code(key, counter, *, algorithm="sha1", digits=6):
    seed = base64.b32decode(key + "=" * (-len(key) % 8))
    digest = hmac.digest(seed, struct.pack(">Q", counter), algorithm)
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset+4], "big") & 0x7fffffff
    return str(value % 10**digits).zfill(digits)


def audit(guest, *, key="", token="", ticket="", answer="", grant_active=False):
    seed = base64.b32decode(key + "=" * (-len(key) % 8)) if key else b""
    values = [value.encode() for value in (vm.password, key, token, ticket, answer) if value]
    if seed:
        values.extend((seed, seed.hex().encode()))
    guest.call("audit-check", samples=[value.hex() for value in values], grant_active=grant_active)
    console = guest.console.read_bytes()
    require(not any(re.search(rb"(?<![0-9])" + value + rb"(?![0-9])", console) if value.isdigit()
                    else value in console for value in values + [b"otpauth://", KEY]), "secret in VM console log")


def verify_confirmation(guest, key, *, hotp=True):
    if hotp:
        answer = code(key, 0)
    else:
        now = guest.call("clock")["time"]
        answer = code(key, int(now)//30)
    send(guest, answer)
    finish(guest, success=True)
    committed(guest)
    return answer


def eligible_denials(guest):
    grant = issue(guest)
    for mode, label in (("locked", "E16"), ("expired", "E17"), ("change", "E18")):
        guest.call("account", mode=mode)
        primary(guest)
        denied = finish(guest)
        require(TOKEN not in denied and KEY not in denied, "ineligible conversation")
        unused(guest, 3)
        if mode != "change":
            pass_case(label)
    guest.call("account", mode="normal")
    primary(guest)
    guest.expect(TOKEN)
    guest.call("account", mode="locked")
    send(guest, grant["token"])
    require(KEY not in finish(guest), "lock during token conversation disclosed provisioning")
    unused(guest, 3)
    guest.call("account", mode="normal")
    guest.call("account-drift", enable=True)
    primary(guest)
    denied = finish(guest)
    require(TOKEN not in denied and KEY not in denied, "unproven topology conversation")
    guest.call("account-drift", enable=False)
    unused(guest, 3)
    pass_case("E19")
    guest.admin("token-revoke", grant=grant["grant"], **BOB)


def reject_wrong_token(guest, grant):
    valid = grant["token"]
    wrong = ("A" if valid[0] != "A" else "B") + valid[1:]
    primary(guest)
    guest.expect(TOKEN)
    send(guest, wrong)
    require(KEY not in finish(guest), "bad Token disclosed provisioning")
    unused(guest, grant["remaining"])
    pass_case("E06")


def serial_otp(guest, provider):
    guest.enroll(provider)
    guest.admin("enable")
    grant = issue(guest, uses=1)
    if provider == "HOTP":
        primary(guest, valid=False)
        denied = finish(guest)
        require(TOKEN not in denied and KEY not in denied, "bad primary reached enrollment")
        unused(guest, 1)
        pass_case("E05")
        reject_wrong_token(guest, grant)
    begin(guest, grant)
    key = read_key(guest)
    unused(guest, 0)
    audit(guest, key=key, token=grant["token"])
    used = verify_confirmation(guest, key, hotp=provider=="HOTP")
    audit(guest, key=key, token=grant["token"], answer=used)
    guest.login(user="bob", answer=used)
    if provider == "HOTP":
        next_code = code(key, 1)
    else:
        guest.wait_step()
        next_code = code(key, int(guest.call("clock")["time"])//30)
    guest.login(user="bob", answer=next_code, success=True)
    pass_case("E01" if provider == "TOTP" else "E02", "E08", "E29", "E30")


def competing(guest, grant):
    first = guest.terminal
    guest.terminal = guest.parallel
    try:
        begin(guest, grant, channel="parallel")
        require(KEY not in finish(guest, channel="parallel"), "parallel begin disclosed provisioning")
    finally:
        guest.terminal = first
        guest.pending = b""


def negative_matrix(guest):
    eligible_denials(guest)
    for mode, label in (("cancel", "E09"), ("mismatch", "E10"), ("eof", "E11"),
                        ("compete", "E12"), ("revoke", "E13"), ("expire", "E14"),
                        ("disable", "E15"), ("kill", "E21"), ("restart", "E22")):
        grant = issue(guest)
        begin(guest, grant)
        key = read_key(guest)
        unused(guest, 2)
        good = code(key, 0)
        if mode == "compete":
            competing(guest, grant)
            unused(guest, 2)
        if mode == "revoke":
            guest.admin("token-revoke", grant=grant["grant"], **BOB)
        if mode == "expire":
            old_time = guest.call("clock")["time"]
            guest.call("clock-set", time=grant["expires"]+1)
        if mode == "disable":
            guest.admin("disable")
        if mode == "restart":
            before = vm.status(guest, "Applied")
            guest.call("restart")
            require(vm.status(guest, "Applied") == before, "restart changed authority")
            verify_confirmation(guest, key)
            retire(guest)
        elif mode == "kill":
            require(guest.call("kill-login")["exit"] < 0, "worker did not die")
            drain(guest)
            unused(guest, 2)
        elif mode == "eof":
            require(guest.call("hangup")["exit"] != 0, "conversation hangup did not fail login")
            drain(guest)
        else:
            answer = "" if mode == "cancel" else good
            if mode == "mismatch":
                valid = {code(key, n) for n in range(4)}
                answer = next(f"{n:06d}" for n in range(5) if f"{n:06d}" not in valid)
            if mode == "compete":
                answer = ""
            send(guest, answer)
            finish(guest)
        require(confirmed(guest) is None, "unexpected Confirmed")
        if mode == "disable":
            guest.admin("enable")
        if mode == "expire":
            guest.call("clock-set", time=old_time+2)
        state = status(guest)
        if mode in {"cancel", "mismatch", "eof", "compete", "kill"}:
            require(state.get("remaining") == 2, "accepted use was refunded")
        if mode in {"expire", "revoke"}:
            require(state["state"] == "Missing", "revoked or expired Grant survived")
        if mode == "disable":
            require(state["state"] == "Stale" and state["remaining"] == 2, "old generation became current")
        if "grant" in state:
            guest.admin("token-revoke", grant=state["grant"], **BOB)
        pass_case(label)
    expired = issue(guest)
    now = guest.call("clock")["time"]
    guest.call("clock-set", time=expired["expires"]+1)
    primary(guest)
    denied = finish(guest)
    require(TOKEN not in denied and KEY not in denied and status(guest)["state"] == "Expired",
            "expired grant reached conversation")
    guest.call("clock-set", time=now+2)
    pass_case("E07")


def late_session_denial(guest):
    grant = issue(guest, uses=1)
    begin(guest, grant)
    key = read_key(guest)
    guest.call("session-limit", enable=True)
    send(guest, code(key, 0))
    result = guest.call("login-result")
    output = drain(guest)
    require(result["exit"] != 0 and SESSION not in output and b"too many" in output.lower(),
            "session limit was not enforced")
    committed(guest)
    guest.call("session-limit", enable=False)
    guest.login(user="bob", answer=code(key, 1), success=True)
    retire(guest)
    pass_case("E20")


def password_change(guest, key):
    guest.call("account", mode="change")
    primary(guest)
    guest.expect(b"Verification code:")
    send(guest, code(key, 1))
    prefix, prompt = guest.expect_one(b"Current password:", b"New password:", b"Login incorrect", SESSION)
    if prompt == b"Current password:":
        send(guest, vm.password)
        more, prompt = guest.expect_one(b"New password:", b"Login incorrect", SESSION)
        prefix += more
    require(prompt == b"New password:", "stock account phase did not request a new password")
    require(TOKEN not in prefix and SESSION not in prefix, "expired password bypassed stock password change")
    replacement = secrets.token_urlsafe(22)
    send(guest, replacement)
    guest.expect(b"Retype new password:")
    send(guest, replacement)
    finish(guest, success=True)
    original = vm.password
    try:
        vm.password = replacement
        guest.login(user="bob", answer=code(key, 2), success=True)
    finally:
        vm.password = original
    pass_case("E18")
    return replacement


def serial_fido(guest, kind):
    guest.call("attach", kind=kind)
    guest.enroll("FIDO")
    guest.admin("enable")
    grant = issue(guest, uses=1)
    begin(guest, grant)
    guest.expect(b"Touch your new security key again")
    finish(guest, success=True)
    committed(guest)
    audit(guest, token=grant["token"])
    guest.login(user="bob", fido=True, success=True)
    pass_case("E03" if kind == "dual" else "E04")


def run(directory, disk, mode):
    with vm.boot(directory, disk, enrollment=True) as guest:
        if mode in ("dual", "legacy"):
            serial_fido(guest, mode)
            return
        if mode == "late":
            guest.enroll("HOTP")
            guest.admin("enable")
            late_session_denial(guest)
            grant = issue(guest, uses=1)
            begin(guest, grant)
            key = read_key(guest)
            verify_confirmation(guest, key)
            password_change(guest, key)
            return
        serial_otp(guest, mode)
        if mode != "HOTP":
            return
        retire(guest)
        negative_matrix(guest)
        late_session_denial(guest)
        grant = issue(guest)
        begin(guest, grant)
        read_key(guest)
        unused(guest, 2)
    with vm.boot(directory, disk, enrollment=True) as guest:
        after = status(guest)
        require(after["grant"] == grant["grant"] and after["expires"] == grant["expires"] and
                after["remaining"] == 2, "reboot changed the existing Grant")
        require(confirmed(guest) is None, "registration recovered after reboot")
        begin(guest, grant)
        key = read_key(guest)
        unused(guest, 1)
        verify_confirmation(guest, key)
        pass_case("E23", "E24")
        password_change(guest, key)


if __name__ == "__main__":
    vm.make_credentials()
    for mode in sys.argv[1:] or ("TOTP", "HOTP", "dual", "legacy"):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="fic82-") as tmp:
            directory = Path(tmp)
            disk = directory/"root.ext4"
            with disk.open("wb") as target:
                target.truncate(96*1024*1024)
            sp.run(["mkfs.ext4", "-q", "-F", str(disk)], check=True)
            run(directory, disk, mode)
