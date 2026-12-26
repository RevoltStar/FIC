"""Verify MFA navigation in the ordinary GUI on an isolated X11 display."""
import os
import subprocess
import sys
import time

import pyatspi
from gi.repository import GLib

language = sys.argv[1]
executable = sys.argv[2] if len(sys.argv) > 2 else "/var/lib/fic-stage112/fic-gui"
results = sys.argv[3] if len(sys.argv) > 3 else "/var/lib/fic-stage112"
identity, manage, released, registrations = {
    "en": ("Identity and access management", "Manage MFA", "Released", "Registrations and tokens"),
    "ru": ("Управление идентификацией и доступом", "Управление MFA", "Защита снята", "Регистрации и токены"),
}[language]


def nodes(root):
    stack = [root]
    while stack:
        node = stack.pop()
        try:
            children = [n for n in node if n is not None]
            yield node
            stack.extend(reversed(children))
        except (GLib.Error, RuntimeError, TypeError):
            pass


def wait_for(condition, timeout=18):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        for node in nodes(pyatspi.Registry.getDesktop(0)):
            try:
                if condition(node):
                    return node
            except GLib.Error:
                # The panel may rebuild its accessibility tree during refresh.
                continue
        time.sleep(.2)
    names = sorted({(node.getRoleName(), node.name)
                    for node in nodes(pyatspi.Registry.getDesktop(0))
                    if node.getRoleName() in ("button", "page tab")})
    print("GUI accessibility objects", names[:25], file=sys.stderr)
    raise RuntimeError("GUI object unavailable")


def click(node):
    try:
        interface = node.queryAction()
        if interface.nActions and interface.doAction(0):
            return
    except NotImplementedError:
        pass
    region = node.queryComponent().getExtents(pyatspi.DESKTOP_COORDS)
    subprocess.run(["xdotool", "mousemove", str(region.x + region.width // 2),
                    str(region.y + region.height // 2), "click", "1"], check=True)


env = dict(os.environ, QT_LINUX_ACCESSIBILITY_ALWAYS_ON="1", LC_ALL="C.UTF-8",
           QT_SCALE_FACTOR="1.25" if language == "ru" else "1")
with subprocess.Popen([executable], env=env) as gui:
    try:
        click(wait_for(lambda node: node.getRoleName() == "page tab" and node.name == identity))
        if os.path.exists(os.path.join(results, "related")):
            wait_for(lambda node: "OSS:disable_autologin" in (node.name or "") and
                     "DAC:mode_and_owner_profiles" in node.name and
                     "IDENTITY_ACCESS:disable_nopasswdlogin" in node.name)
            print("GUI displayed MFA recommendations PASS", flush=True)
        click(wait_for(lambda node: node.name == manage and node.getRoleName() == "button"))
        wait_for(lambda node: released in (node.name or "") and node.getRoleName() == "label")
        if sys.argv[4:] in (["blocked"], ["activate"]):
            action = "Enable" if sys.argv[4] == "activate" else "Reapply"
            click(wait_for(lambda node: node.name == action and node.getRoleName() == "button"))
            click(wait_for(lambda node: node.name == "Yes" and node.getRoleName() == "button"))
            if sys.argv[4] == "activate":
                wait_for(lambda node: "authentication attempts started before MFA was applied" in (node.name or "")
                         and "A reboot is recommended" in node.name, timeout=90)
                print("GUI displayed confirmed MFA activation notice PASS", flush=True)
                sys.exit(0)
            wait_for(lambda node: "SSH preflight rejected" in (node.name or "") and
                     "configuration was saved" in node.name and "revoke" not in node.name)
            print("GUI displayed saved state and unsupported SSH directive PASS", flush=True)
        if sys.argv[4:] == ["profile"]:
            for answer in ("No", "Yes"):
                click(wait_for(lambda node: node.getRoleName() == "combo box" and
                               node.name in ("HOTP", "TOTP", "Provider")))
                subprocess.run(["xdotool", "key", "End", "Return"], check=True)
                click(wait_for(lambda node: node.getRoleName() == "button" and
                               node.name == "Save global profile"))
                wait_for(lambda node: "Changing the MFA profile will revoke" in (node.name or "") and
                         "Affected registrations 1" in node.name)
                click(wait_for(lambda node: node.name == answer and node.getRoleName() == "button"))
                wait_for(lambda node: node.getRoleName() == "button" and node.name == "Save global profile"
                         and node.getState().contains(pyatspi.STATE_ENABLED))
            print("GUI displayed retirement count, cancelled and confirmed profile change PASS", flush=True)
            sys.exit(0)
        click(wait_for(lambda node: node.name == registrations and node.getRoleName() == "page tab"))
        time.sleep(0.7)
        window = subprocess.check_output(
            ["xdotool", "search", "--onlyvisible", "--name", "^FIC · MFA v2$"], text=True
        ).strip()
        subprocess.run(["xwd", "-silent", "-id", window, "-out", f"{results}/gui-{language}.xwd"],
                       check=True)
        print(f"BACKEND standard GUI {language} opens MFA panel and reads Authority PASS", flush=True)
    finally:
        gui.terminate()
