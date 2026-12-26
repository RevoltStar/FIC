"""Root-only disposable fixture. Never print an IPC body or provisioning material."""
import concurrent.futures
import fcntl
import grp
import hmac
import json
import os
from pathlib import Path
import signal
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time

if os.geteuid() != 0:
    sys.exit(77)
try:
    group = grp.getgrnam("fic").gr_gid
except KeyError:
    sys.exit(77)

binary = sys.argv[1]
alice = dict(user="alice", uid=1001)
bob = dict(user="bob", uid=1002)
carol = dict(user="carol", uid=1003)
secrets = []
timings = {}
process = None


def start(mode="serve"):
    global process
    started = time.monotonic()
    process = subprocess.Popen([binary, mode, base], stdout=logs, stderr=logs)
    for _ in range(500):
        assert process.poll() is None, "startup"
        if path.exists():
            timings.setdefault("startup", []).append(time.monotonic() - started)
            return
        time.sleep(.005)
    raise RuntimeError("timeout")


def stop():
    if process and process.poll() is None:
        process.terminate()
        assert process.wait(timeout=3) == 0


def snapshot():
    return {f: f.read_bytes() for f in state.rglob("*")
            if f.is_file() and f.name != "audit" and not f.name.endswith("lock")}


def request(op, lost=False, **kw):
    started = time.monotonic()
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
        s.settimeout(4)
        s.connect(str(path))
        data = dict(api_version=1, command="mfa_v2", operation=op, **kw)
        s.sendall(json.dumps(data).encode())
        frame = s.recv(65536, socket.MSG_PEEK if lost else 0)
        if lost:
            assert frame
            return
        magic, size, offset, length = struct.unpack("!4I", frame[:16])
        assert magic == 0x464943 and offset == 0 and length == size == len(frame) - 16
        reply = json.loads(frame[16:])
        assert reply["api_version"] == 1
        timings.setdefault(op, []).append(time.monotonic() - started)
        for key in ["seed_hex", "ticket", "token"]:
            if key in reply:
                secrets.append(reply[key].encode())
        if op in ("list", "status", "token-status") or not reply["ok"]:
            assert not any(secret in frame for secret in secrets)
        return reply


def ok(op, **kw):
    result = request(op, **kw)
    assert result["ok"], (op, result["message"])
    return result


def deny(op, reason=None, **kw):
    before = snapshot()
    result = request(op, **kw)
    assert not result["ok"] and (not reason or result["message"] == reason), (op, result["message"])
    assert snapshot() == before, op


def proof(target):
    for row in ok("list")["entries"]:
        if row["uid"] == target["uid"]:
            return dict(target, revision=row["revision"], instance=row["instance"])
    raise AssertionError("missing entry")


def confirm(begin, hotp=False, **kw):
    if not hotp:
        remaining = 30 - time.time() % 30
        if remaining < 2:
            time.sleep(remaining + .05)
    counter = 0 if hotp else int(time.time()) // 30
    mac = hmac.digest(bytes.fromhex(begin["seed_hex"]), struct.pack(">Q", counter), "sha1")
    index = mac[-1] & 15
    value = int.from_bytes(mac[index:index + 4], "big") & 0x7fffffff
    code = "%06d" % (value % 1000000)
    secrets.append(json.dumps(code).encode())
    return dict(ticket=begin["ticket"], answer=code, **kw)


def race(a, b):
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        futures = [pool.submit(f) for f in (a, b)]
        return [f.result() for f in futures]


def other_actor(authorized, **params):
    pid = os.fork()
    if not pid:
        try:
            os.setgroups([group] if authorized else [])
            os.setgid(65534)
            os.setuid(65534)
            result = request("cancel", **params)
            os._exit(0 if authorized and result["message"] == "InvalidTicket" else 1)
        except PermissionError:
            os._exit(int(authorized))
        except BaseException:
            os._exit(1)
    assert os.waitpid(pid, 0)[1] == 0


def interrupted_replace():
    original = ok("list")["entries"]
    params = confirm(ok("replace", **proof(alice)))
    (state/"pinned").unlink(missing_ok=True)
    (state/"hold").touch()
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as stream:
        stream.connect(str(path))
        stream.sendall(json.dumps(dict(api_version=1, command="mfa_v2",
                                       operation="confirm", **params)).encode())
        for _ in range(500):
            if (state/"pinned").exists():
                break
            time.sleep(.005)
        assert (state/"pinned").exists()
        process.kill()
        assert process.wait(timeout=3) == -signal.SIGKILL
    path.unlink(missing_ok=True)
    (state/"hold").unlink()
    (state/"pinned").unlink()
    start()
    deny("token-status", "Registered", **alice)
    leftovers = [next((state/d).glob(".1001.tmp.*")) for d in ("records", "receipts")]
    assert ok("list")["entries"] == original

    # Only the killed writer's candidates remain visible. Neither may bootstrap.
    for folder in ("records", "receipts"):
        (state/folder/"1001").rename(base/folder)
    assert not ok("list")["entries"]
    deny("enable", "BootstrapRequired")
    for folder in ("records", "receipts"):
        (base/folder).rename(state/folder/"1001")
    assert all(f.is_file() for f in leftovers)
    assert ok("list")["entries"] == original


def run():
    start()
    other_actor(False)
    marker = b"unique-invalid-material-01"
    secrets.append(marker)
    for packet in [b'{"api_version":1,"command":"mfa_v2","answer":"' + marker,
                   b'{"api_version":1,"command":"mfa_v2","operation":"status","operation":"enable"}']:
        before = snapshot()
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as stream:
            stream.settimeout(4)
            stream.connect(str(path))
            stream.sendall(packet)
            frame = stream.recv(65536)
            assert marker not in frame and not json.loads(frame[16:])["ok"]
        assert before == snapshot()
    deny("unknown")
    deny("status", extra=True)
    for field in ("TYPE", "provider", "path", "actor", "primary", "generation"):
        deny("create", **alice, **{field: "untrusted"})
    deny("create", user="alice", uid=1002)
    deny("create", user="missing", uid=9999)
    deny("profile", profile=dict(provider="FIDO", digits=6))
    deny("profile", profile=dict(provider="HOTP", lookahead=True))
    deny("profile", profile=dict(provider="TOTP", digits=2**40))
    deny("enable", "BootstrapRequired")
    deny("resolve", **alice)
    assert ok("resolve", user="alice")["uid"] == 1001
    deny("resolve", user="1001")
    pending = ok("create", **alice)
    assert pending["profile"] == ok("status")["profile"]
    assert pending["user"] == "alice" and pending["uid"] == 1001 and pending["issuer"]
    assert "counter" not in pending
    ok("profile", profile=dict(provider="HOTP"))
    ok("profile", profile=dict(provider="TOTP"))
    deny("confirm", **confirm(pending))
    pending = ok("create", **alice)
    other_actor(True, ticket=pending["ticket"])
    deny("enable", "BootstrapRequired")
    ok("cancel", ticket=pending["ticket"])
    deny("confirm", **confirm(pending))
    begin = ok("create", **alice)
    params = confirm(begin)
    request("confirm", lost=True, **params)
    deny("confirm", **params)
    assert ok("list")["entries"][0]["state"] == "Confirmed"
    deny("remove-key", "InvalidKey", key="0"*64, **proof(alice))
    interrupted_replace()
    deny("profile", "RetirementRequired", profile=dict(provider="HOTP"))
    data = state/"records"/"1001"
    before = data.read_bytes()
    earlier = (state/"profile").read_bytes()
    ok("profile", profile=dict(provider="TOTP", limit=8))
    assert data.read_bytes() == before
    subprocess.run([binary, "measure", base], check=True)
    for name in ["journal", "journal.initialized", "profile", "rp"]:
        file = state/name
        file.rename(state/"saved")
        deny("profile", profile=dict(provider="HOTP"))
        (state/"saved").rename(file)
    with open(state/"authority.context-lock", "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
        deny("enable", "Busy")
    (state/"fail-config").touch()
    deny("profile", "ConfigSave", profile=dict(provider="TOTP", limit=9))
    (state/"fail-config").unlink()
    (state/"fail-journal").touch()
    assert request("enable")["message"] == "SystemIntent"
    assert ok("status")["lifecycle"] == "Partial"
    (state/"fail-journal").unlink()
    (state/"pause-system").touch()
    assert request("enable")["message"] == "Partial"
    partial = ok("status")
    assert partial["system"] and not partial["ssh"] and partial["lifecycle"] == "Partial"
    deny("profile", "NotReleased", profile=dict(provider="HOTP"))
    stop()
    start()
    (state/"pause-system").unlink()
    start_time = time.monotonic()
    ok("enable")
    print("activation retry", round(1000 * (time.monotonic() - start_time), 3), "ms")
    status = ok("status")
    assert status["generation"] == partial["generation"] and status["ssh"] and status["system"]
    assert status["lifecycle"] == "Applied"
    current = (state/"profile").read_bytes()
    (state/"profile").write_bytes(earlier)
    assert ok("status")["lifecycle"] == "RecoveryRequired"
    deny("enable", "RecoveryRequired")
    deny("token-issue", "Authority", **bob)
    (state/"profile").write_bytes(current)
    before = snapshot()
    for _ in range(3):
        ok("enable")
    assert snapshot() == before
    deny("profile", "NotReleased", profile=dict(provider="HOTP"))
    deny("token-issue", **alice)
    deny("revoke", "LastRegistration", **proof(alice))
    deny("token-issue", **bob, uses=0)
    deny("token-issue", **bob, ttl=299)
    request("token-issue", lost=True, **bob)
    info = ok("token-status", **bob)
    deny("token-issue", **bob)
    result = race(lambda: request("token-issue", **bob),
                  lambda: request("token-revoke", **bob, grant=info["grant"]))
    assert result[1]["ok"]
    if result[0]["ok"]:
        ok("token-revoke", **bob, grant=result[0]["grant"])
    results = race(*[lambda: request("token-issue", **bob)]*2)
    assert sum(r["ok"] for r in results) == 1
    grant = next(r for r in results if r["ok"])
    assert grant["expires"] - grant["issued"] == 3600 and grant["remaining"] == 3
    token = grant["token"].encode()

    def consume(expected):
        result = subprocess.run([binary, "consume", base], input=token, stdout=logs, stderr=logs)
        assert (result.returncode == 0) == expected

    (state/"hold").touch()
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        future = pool.submit(consume, True)
        for _ in range(500):
            if (state/"pinned").exists():
                break
            time.sleep(.005)
        assert (state/"pinned").exists()
        try:
            assert request("disable")["message"] == "Busy"
            assert ok("status")["lifecycle"] == "Applied"
        finally:
            (state/"hold").unlink()
        future.result()
    pending = ok("create", **carol)
    deny("confirm", ticket=pending["ticket"], answer=marker.decode())
    stop()
    start()
    deny("confirm", **confirm(pending))
    assert ok("status")["generation"] == status["generation"]
    restored = ok("token-status", **bob)
    assert restored["remaining"] == 2 and restored["expires"] == grant["expires"]
    consume(True)
    assert ok("token-status", **bob)["remaining"] == 1
    pending = ok("create", **carol)
    ok("disable")
    deny("confirm", **confirm(pending))
    start_time = time.monotonic()
    ok("enable")
    print("new generation and apply", round(1000 * (time.monotonic() - start_time), 3), "ms")
    assert ok("status")["generation"] != status["generation"]
    consume(False)
    assert not ok("token-status", **bob)["current"]
    ok("token-revoke", grant=grant["grant"], **bob)
    ok("confirm", **confirm(ok("create", **bob)))
    a, b = proof(alice), proof(bob)
    pending = ok("replace", **a)
    ok("revoke", **a)
    deny("confirm", **confirm(pending))
    ok("confirm", **confirm(ok("create", **alice)))
    deny("revoke", "Stale", **a)
    a = proof(alice)
    pair = race(lambda: request("revoke", **a), lambda: request("revoke", **b))
    assert sum(r["ok"] for r in pair) == 1
    ok("token-issue", **carol)
    file = state/"profile"
    original = file.read_bytes()
    file.write_bytes(b"invalid")
    deny("status", "ConfigInvalid")
    ok("disable")
    file.write_bytes(original)
    target = bob if pair[0]["ok"] else alice
    held = proof(target)
    passwd = state/"passwd"
    old = passwd.read_text()
    passwd.write_text(f'other:x:{target["uid"]}:1001::/:/bin/sh\n' + old)
    deny("retire-orphan", **held)
    passwd.write_text(old.replace(target["user"], "other"))
    deny("enable", "BootstrapRequired")
    deny("retire-orphan", **dict(held, user="other"))
    ok("retire-orphan", **held)
    passwd.write_text(old)
    profile = dict(provider="HOTP", limit=10)
    ok("confirm", **confirm(ok("create", **alice)))
    before = snapshot()
    preview = ok("profile", profile=profile, preview=True)
    assert preview["affected"] == 1 and snapshot() == before
    ok("confirm", **confirm(ok("create", **bob)))
    deny("profile", "Stale", profile=profile, confirmation=preview["confirmation"])
    preview = ok("profile", profile=profile, preview=True)
    assert preview["affected"] == 2 and preview["grants"] == 1
    (state/"fail-config").touch()
    result = request("profile", profile=profile, confirmation=preview["confirmation"])
    assert not result["ok"] and result["message"] == "ConfigSave" and result["retired"] == 3
    (state/"fail-config").unlink()
    assert ok("status")["profile"]["provider"] == "TOTP"
    assert all(row["state"] == "Empty" for row in ok("list")["entries"])
    deny("profile", "Stale", profile=profile, confirmation=preview["confirmation"])
    ok("confirm", **confirm(ok("create", **alice)))
    preview = ok("profile", profile=profile, preview=True)
    assert preview["affected"] == 1 and preview["grants"] == 0
    assert ok("profile", profile=profile, confirmation=preview["confirmation"])["retired"] == 1
    assert not ok("token-status", **carol)["current"]

    hotp = ok("create", **alice)
    (state/"fail-store").touch()
    deny("confirm", "Storage", **confirm(hotp, True))
    (state/"fail-store").unlink()
    ok("confirm", **confirm(ok("create", **alice), True))
    obj = state/"records"/"1001"
    receipt = state/"receipts"/"1001"
    for file, label in [(obj, "ReceiptOnly"), (receipt, "NoReceipt")]:
        file.rename(state/"saved")
        assert ok("list")["entries"][0]["state"] == label
        deny("create", **alice)
        (state/"saved").rename(file)
    old = receipt.read_bytes()
    receipt.write_bytes(b"broken")
    deny("create", **alice)
    assert ok("list")["entries"][0]["state"] == "Mismatch"
    receipt.write_bytes(old)
    ok("enable")
    ok("disable")
    (state/"fail-sync").touch()
    assert request("enable")["message"] == "DurabilityUnknown"
    (state/"fail-sync").unlink()
    partial = ok("status")
    assert partial["lifecycle"] == "Partial" and partial["ssh"]
    deny("profile", "NotReleased", profile=dict(provider="TOTP"))
    ok("enable")
    assert ok("status")["generation"] == partial["generation"]
    ok("disable")
    (state/"cut").touch()
    try:
        request("enable")
        raise AssertionError("expected crash")
    except (struct.error, ConnectionResetError):
        assert process.wait(timeout=3) == 42
    path.unlink(missing_ok=True)
    (state/"cut").unlink()
    start()
    partial = ok("status")
    assert partial["lifecycle"] == "Partial"
    ok("enable")
    assert ok("status")["generation"] == partial["generation"]
    audit = state/"audit"
    audit.rename(state/"saved")
    audit.mkdir()
    issued = ok("token-issue", **bob)
    assert issued["audit_failed"]
    audit.rmdir()
    (state/"saved").rename(audit)
    assert ok("token-status", **bob)["grant"] == issued["grant"]
    ok("token-revoke", **bob, grant=issued["grant"])
    stop()
    start("short")
    pending = ok("create", **carol)
    time.sleep(.5)
    deny("confirm", **confirm(pending, True))
    stop()
    start()
    pending = ok("create", **carol)
    with open(state/"authority.context-lock", "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        (state/"package").write_text("UNINSTALLING\n")
    deny("confirm", **confirm(pending, True))
    deny("token-issue", "Package", **bob)
    deny("create", "Package", **carol)
    assert not any(s in Path(f"/proc/{process.pid}/cmdline").read_bytes() for s in secrets)
    stop()
    logs.flush()
    events = [json.loads(line) for line in audit.read_text().splitlines()]
    assert all(e["peer"]["available"] for e in events)
    for operation in ("create", "confirm", "cancel", "revoke", "token-issue", "token-revoke",
                      "enable", "disable", "profile", "retire-orphan"):
        assert any(e["mfa"].get("operation") == operation and e["result"]["ok"] for e in events), operation
    assert any(e["mfa"].get("grant") and e["mfa"].get("user") == "bob" for e in events)
    assert any(not e["result"]["ok"] for e in events)
    for f in (audit, state/"journal", base/"output"):
        assert not any(s in f.read_bytes() for s in secrets), "secret leakage"
    for name, durations in timings.items():
        print(name, len(durations), round(1000 * statistics.median(durations), 3), "ms median")


with tempfile.TemporaryDirectory(dir="/run") as tmp:
    base = Path(tmp)
    base.chmod(0o755)
    state = base/"state"
    path = base/"ipc"/"admin.sock"
    subprocess.run([binary, "init", base], check=True)
    with open(base/"output", "wb") as logs:
        try:
            run()
        finally:
            stop()
