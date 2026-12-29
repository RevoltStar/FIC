"""Read the current XFCE dialog prompt without reading any entry text."""
from pathlib import Path
import subprocess
import sys
import time


def probe(pid):
    import pyatspi
    from gi.repository import GLib

    def nodes(root):
        yield root
        for child in root:
            if child is not None:
                yield from nodes(child)

    # GTK embeds the dialog's GtkPlug in the screensaver's accessible tree.
    # The dialog's own application root can have no children. Match the
    # dialog PID on widgets, which belong to the plug across that boundary.
    required = (pyatspi.STATE_SHOWING, pyatspi.STATE_SENSITIVE,
                pyatspi.STATE_ENABLED, pyatspi.STATE_EDITABLE)
    entries = []
    otp = False
    try:
        for app in pyatspi.Registry.getDesktop(0):
            if app is None:
                continue
            for node in nodes(app):
                role = node.getRole()
                if role not in (pyatspi.ROLE_PASSWORD_TEXT, pyatspi.ROLE_LABEL):
                    continue
                if node.get_process_id() != pid:
                    continue
                state = node.getState()
                if role == pyatspi.ROLE_PASSWORD_TEXT:
                    entries.append("".join(str(int(state.contains(flag))) for flag in required))
                elif state.contains(pyatspi.STATE_SHOWING):
                    otp |= (node.name or "").strip() == "Verification code:"
    except (GLib.Error, RuntimeError):
        return "dialog-tree-changed"
    if "1111" in entries:
        return "otp-ready" if otp else "primary-ready"
    return "entry-not-ready:" + ",".join(entries)


class XfcePrompt:
    def __init__(self, client, dialog_pid):
        self.client = client
        self.dialog_pid = dialog_pid
        self.source = Path(__file__).read_bytes()

    def wait(self, expected, pid=None, timeout=16):
        deadline = time.monotonic() + timeout
        state = "no-dialog"
        timeouts = 0
        while time.monotonic() < deadline:
            current = self.dialog_pid()
            if pid is not None and current != pid:
                raise RuntimeError(f"XFCE dialog changed while waiting for {expected} prompt")
            if current is not None:
                try:
                    result = subprocess.run(
                        [*self.client, "/usr/bin/python3", "-B", "-", str(current)],
                        input=self.source, capture_output=True,
                        timeout=min(2, max(0.01, deadline - time.monotonic())))
                    output = result.stdout.strip()
                    if result.returncode == 0 and output in (
                            b"primary-ready", b"otp-ready", b"dialog-tree-changed"):
                        state = output.decode()
                    elif result.returncode == 0 and output.startswith(b"entry-not-ready:") and all(
                            char in b"01," for char in output.partition(b":")[2]):
                        state = output.decode()
                    else:
                        error = next((kind for kind in (
                            b"ModuleNotFoundError", b"AttributeError", b"TypeError", b"ValueError", b"ImportError",
                            b"org.freedesktop.DBus.Error.ServiceUnknown", b"org.freedesktop.DBus.Error.NoReply",
                            b"org.freedesktop.DBus.Error.Spawn", b"Permission denied", b"No such file or directory",
                            b"Couldn't connect to accessibility bus", b"Error retrieving accessibility bus address")
                                      if kind in result.stderr), b"unknown")
                        state = f"probe-failed:{result.returncode}:{error.decode()}"
                    if state == f"{expected}-ready" and self.dialog_pid() == current:
                        return current
                except subprocess.TimeoutExpired:
                    timeouts += 1
            time.sleep(min(0.1, max(0, deadline - time.monotonic())))
        raise RuntimeError(f"XFCE {expected} prompt unavailable within {timeout}s "
                           f"(last state: {state}, probe timeouts: {timeouts})")


if __name__ == "__main__":
    print(probe(int(sys.argv[1])))
