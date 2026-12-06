#!/usr/bin/python3
"""Check the dedicated VM's visible frame transport without saving an image."""

import fcntl
import os
import struct
import time
import subprocess


def input_keys(keys):
    fd = os.open('/dev/uinput', os.O_WRONLY | os.O_NONBLOCK)
    try:
        fcntl.ioctl(fd, 0x40045564, 1)  # UI_SET_EVBIT EV_KEY
        for key in range(1, 256):
            fcntl.ioctl(fd, 0x40045565, key)
        os.write(fd, struct.pack('80sHHHHI', b'FIC disposable GUI fixture', 3, 1, 1, 1, 0) + bytes(1024))
        fcntl.ioctl(fd, 0x5501)  # UI_DEV_CREATE
        time.sleep(1)
        def emit(key, value):
            os.write(fd, struct.pack('llHHi', 0, 0, 1, key, value))
            os.write(fd, struct.pack('llHHi', 0, 0, 0, 0, 0))
        for key in keys:
            emit(key, 1)
            time.sleep(.025)
            emit(key, 0)
            time.sleep(.025)
        time.sleep(.25)
    finally:
        fcntl.ioctl(fd, 0x5502)
        os.close(fd)

if __name__ == "__main__":
    if os.geteuid() != 0 or subprocess.check_output(
        ["hostname"], text=True
    ).strip() != "debian13m2":
        raise SystemExit("Run as root on the dedicated Debian 13 VM")

    input_keys([42])  # Wake the greeter without submitting credentials.
    subprocess.run(
        [
            "ffmpeg", "-nostdin", "-v", "error", "-f", "kmsgrab",
            "-i", "-", "-frames:v", "1", "-vf", "hwdownload,format=bgr0",
            "-f", "null", "-",
        ],
        check=True,
        timeout=15,
    )
    print("KMS_FRAME_PASS")
