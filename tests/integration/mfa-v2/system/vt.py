"""Linux VT acceptance using QEMU keyboard input and VGA pixel capture."""
import base64
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time
import urllib.parse

import enrollment as test
import vm
from vm import require


class Qmp:
    def __init__(self, connection):
        self.connection = connection
        self.replies = connection.makefile("rb")
        require("QMP" in json.loads(self.replies.readline()), "QMP greeting")
        self.call("qmp_capabilities")

    def call(self, command, **arguments):
        data = {"execute": command, "arguments": arguments}
        self.connection.sendall(json.dumps(data).encode()+b"\n")
        while True:
            reply = json.loads(self.replies.readline())
            if "event" not in reply:
                require("return" in reply, "QMP " + command)
                return reply["return"]

    def type_line(self, value):
        time.sleep(.15)
        for char in value + "\n":
            key = {"_": "minus", "-": "minus", "\n": "ret"}.get(char,char.lower())
            names = ["shift",key] if char.isupper() or char == "_" else [key]
            for down, order in ((True, names), (False, reversed(names))):
                events = [{"type":"key", "data":{"down":down, "key":{"type":"qcode", "data":name}}}
                          for name in order]
                self.call("input-send-event", events=events)
                time.sleep(.04)

    def capture(self, directory):
        image = directory/"current.ppm"
        try:
            self.call("screendump", filename=str(image))
            with image.open("rb") as data:
                pixels = data.read()
        finally:
            image.unlink(missing_ok=True)
        return pixels


def decode(pixels):
    decoder = os.environ.get("FIC_VT_ZBARIMG", "zbarimg")
    result = sp.run([decoder, "--quiet", "--raw", "-"], input=pixels,
                    capture_output=True, timeout=10)
    require(result.returncode in (0,4), "independent QR decoder failed to run")
    return result.stdout.strip().decode()


def verify_quiet_zone(ppm, geometry):
    magic, dimensions, depth, pixels = ppm.split(b"\n", 3)
    width, height = map(int, dimensions.split())
    require(magic == b"P6" and depth == b"255" and len(pixels) == width * height * 3,
            "unexpected QMP screen format")
    rows, cols = geometry
    cell_width, cell_height = width // cols, height // rows
    white = bytes(min(pixels[i:i+3]) >= 170 for i in range(0, len(pixels), 3))
    raster = [white[y:y+width] for y in range(0, len(white), width)]
    first = next((y for y,line in enumerate(raster) if line.startswith(b"\1" * (21*cell_width))), None)
    require(first is not None, "no light background on VT")
    qr_width = len(raster[first]) - len(raster[first].lstrip(b"\1"))
    require(qr_width % cell_width == 0, "QR split across cells")
    modules = qr_width // cell_width
    qr_height = ((modules+1)//2) * cell_height
    require(first + qr_height <= height, "QR extends beyond screen")
    box = [line[:qr_width] for line in raster[first:first+qr_height]]
    x_margin, y_margin = 4*cell_width, 2*cell_height
    require(all(all(line) for line in box[:y_margin] + box[-y_margin:]) and
            all(all(line[:x_margin]) and all(line[-x_margin:]) for line in box) and
            any(0 in line[x_margin:-x_margin] for line in box[y_margin:-y_margin]),
            "VT QR quiet zone or contrast")


def expect(guest, marker):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if guest.call("vt-expect", marker=marker)["found"]:
            return
        for failure in ("Login incorrect", "timed out after"):
            require(not guest.call("vt-expect", marker=failure)["found"], "Linux VT login: "+failure)
        time.sleep(.1)
    raise RuntimeError("Linux VT prompt missing: " + marker)


def uri(profile, key, issuer, account):
    hotp = profile["provider"] == "HOTP"
    query = [("secret", key), ("issuer", issuer), ("algorithm", profile.get("algorithm","SHA1")),
             ("digits", profile.get("digits",6)),
             ("counter",0) if hotp else ("period",profile.get("period",30))]
    label = urllib.parse.quote(issuer, safe="") + ":" + urllib.parse.quote(account, safe="")
    return f"otpauth://{'hotp' if hotp else 'totp'}/{label}?" + urllib.parse.urlencode(query)


def run(directory, disk, mode):
    profile = {"provider": "HOTP" if mode == "hotp" else "TOTP"}
    if mode == "long":
        profile.update(algorithm="SHA512", digits=8, period=60)
    geometry = {"narrow":[48,40], "short":[20,128]}.get(mode)
    with vm.boot(directory, disk, enrollment=True, vt=True) as guest:
        guest.admin("profile", profile=profile)
        # Bootstrap is registered through the normal administrative API.
        entry = guest.admin("create", user="alice", uid=1001)
        hotp = profile["provider"] == "HOTP"
        period = profile.get("period",30)
        algorithm = profile.get("algorithm","SHA1").lower()
        digits = profile.get("digits",6)
        seed = base64.b32encode(bytes.fromhex(entry["seed_hex"])).decode().rstrip("=")
        slot = 0 if hotp else int(guest.call("clock")["time"])//period
        guest.admin("confirm", ticket=entry["ticket"],
                    answer=test.code(seed, slot, algorithm=algorithm, digits=digits))
        guest.admin("enable")
        grant = test.issue(guest, uses=1)
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(20)
            connection.connect(str(directory/"qmp"))
            qmp = Qmp(connection)
            real = guest.call("vt-setup", geometry=geometry)["geometry"]
            require(real[0] >= 40 and real[1] >= 100, f"expected framebuffer Linux VT, got {real}")
            guest.call("login", user="bob", channel="vt")
            expect(guest, "Password:")
            qmp.type_line(vm.password)
            expect(guest, "Enrollment Token:")
            qmp.type_line(grant["token"])
            expect(guest, "Enrollment confirmation code:")
            key = guest.call("vt-key", algorithm=algorithm.upper())["key"]
            require(key, "manual setup key missing in Linux VT")
            expected = uri(profile, key, entry["issuer"], "bob")
            pixels = qmp.capture(directory)
            decoded = decode(pixels)
            require(decoded == (expected if geometry is None else ""),
                    "VGA QR was missing, malformed or present on insufficient geometry")
            color = guest.call("vt-color")["background_cells"]
            require(bool(color) == (geometry is None), "unexpected colored QR cells")
            if geometry is None:
                verify_quiet_zone(pixels, real)
            slot = 0 if hotp else int(guest.call("clock")["time"])//period
            answer = test.code(key, slot, algorithm=algorithm, digits=digits)
            test.audit(guest, key=key, token=grant["token"], ticket=entry["ticket"])
            qmp.type_line(answer)
            expect(guest, test.SESSION.decode())
            require(guest.call("login-result", channel="vt")["exit"] == 0, "VT session")
            test.committed(guest)
            require(not guest.call("vt-key")["key"], "provisioning remained on VT after login")
            test.audit(guest, key=key, token=grant["token"], ticket=entry["ticket"], answer=answer)
        labels = {"totp":"E25", "hotp":"E26", "long":"E27", "narrow":"E28-width", "short":"E28-height"}
        test.pass_case(labels[mode])


if __name__ == "__main__":
    vm.make_credentials()
    for mode in sys.argv[1:] or ("totp", "hotp", "long", "narrow", "short"):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="fic82-vt-") as folder:
            directory = Path(folder)
            disk = directory/"root.ext4"
            with disk.open("wb") as image:
                image.truncate(96*1024*1024)
            sp.run(["mkfs.ext4", "-q", "-F", str(disk)], check=True)
            run(directory, disk, mode)
