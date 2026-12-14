"""Disposable QEMU TCG guest. Run from the directory with kernel and init.gz."""
import os
import socket
import sys
import subprocess
import tempfile
import time


def boot(disk, action, orderly=False, token=None):
    path = disk + ".serial"
    if os.path.exists(path):
        os.unlink(path)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(path)
        server.listen()
        server.settimeout(15)
        args = [
            "qemu-system-x86_64", "-cpu", "max", "-accel", "tcg", "-m", "768",
            "-smp", "2", "-display", "none", "-nic", "none", "-no-reboot",
            "-kernel", "kernel", "-initrd", "init.gz",
            "-drive", f"file={disk},if=virtio,cache=none,format=raw",
            "-append", f"console=ttyS0 quiet panic=1 stage={action}" + (" orderly" if orderly else ""),
            "-serial", "stdio", "-serial", "unix:" + path,
        ]
        vm = subprocess.Popen(args, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL)
        try:
            channel, _ = server.accept()
            with channel:
                channel.settimeout(90 if admin else 45)
                issuing = action == "issue" or (admin and action in ("dual", "legacy"))
                for line in vm.stdout:
                    print(line.decode(errors="replace").strip(), flush=True)
                    if (admin and line.strip() == b"READY") or (
                            not admin and line.startswith(b"Guest") and (issuing or token is not None)):
                        if issuing:
                            token = bytearray()
                            while len(token) < 32:
                                chunk = channel.recv(32 - len(token))
                                if not chunk:
                                    raise RuntimeError("serial channel closed")
                                token.extend(chunk)
                        time.sleep(1)  # let the guest open ttyS1
                        channel.sendall(token + b"\n" if admin else token)
                    expected = "PENDING" if action == "issue" else "DONE " + action
                    if line.strip() == expected.encode():
                        if orderly:
                            if vm.wait(timeout=25):
                                raise RuntimeError("reboot failed")
                        else:
                            vm.kill()
                        return token
            raise RuntimeError(action)
        finally:
            vm.kill()
            vm.wait()


admin = sys.argv[1:] == ["--admin"]
clients = sys.argv[1:] == ["--clients"]
scenarios = ("dual", "legacy") if admin or clients else ("orderly", "cut", "dual", "legacy")
for scenario in scenarios:
    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
        image = tmp + "/disk"
        subprocess.run(["truncate", "-s", "96M", image], check=True)
        subprocess.run(["mkfs.ext4", "-q", "-F", image], check=True)
        if scenario in ("dual", "legacy"):
            bearer = boot(image, scenario, orderly=admin or clients)
            if admin:
                boot(image, "check", orderly=True, token=bearer)
                bearer.clear()
        else:
            bearer = boot(image, "issue", orderly=scenario == "orderly")
            boot(image, "confirm", token=bearer)
            boot(image, "check", token=bearer)
            bearer.clear()
