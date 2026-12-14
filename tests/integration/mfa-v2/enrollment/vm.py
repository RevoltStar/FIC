"""Disposable QEMU TCG guest. Run from the directory with kernel and init.gz."""
import os
import socket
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
                channel.settimeout(45)
                for line in vm.stdout:
                    print(line.decode(errors="replace").strip(), flush=True)
                    if line.startswith(b"Guest") and action not in ("dual", "legacy"):
                        if action == "issue":
                            token = bytearray()
                            while len(token) < 32:
                                chunk = channel.recv(32 - len(token))
                                if not chunk:
                                    raise RuntimeError("serial channel closed")
                                token.extend(chunk)
                        time.sleep(1)  # let the guest open ttyS1
                        channel.sendall(token)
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


for scenario in ("orderly", "cut", "dual", "legacy"):
    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
        image = tmp + "/disk"
        subprocess.run(["truncate", "-s", "96M", image], check=True)
        subprocess.run(["mkfs.ext4", "-q", "-F", image], check=True)
        if scenario in ("dual", "legacy"):
            boot(image, scenario)
        else:
            bearer = boot(image, "issue", orderly=scenario == "orderly")
            boot(image, "confirm", token=bearer)
            boot(image, "check", token=bearer)
            bearer.clear()
