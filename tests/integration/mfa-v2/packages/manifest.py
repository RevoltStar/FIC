"""Check production artifacts inside actual Debian 13 archives."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile

directory = Path(sys.argv[1])
names = {"fic", "fic-dick", "fic-cli", "fic-gui", "fic-gui-system-qt",
         "fic-prelogin", "fic-session-agent"}
forbidden = {"mfa_admin_tests", "mfa_system_daemon", "fic-cli-v2", "fic-gui-v2",
             "pam_fic_ssh_handoff_probe.so", "mfa_ssh_identity_probe", "mfa_ssh_mixed_fixture_trust",
             "pam_fic_ssh_stage.so", "pam_fic_unlock_totp.so", "pam_fic_mfa_session.so",
             "pam_fic_unlock_stage.so", "fic-unlock-totp"}


def member_map(package, option):
    with subprocess.Popen(["dpkg-deb", option, package], stdout=subprocess.PIPE) as process:
        with tarfile.open(mode="r|", fileobj=process.stdout) as stream:
            entries = {member.name.removeprefix("./"): member for member in stream}
        process.stdout.read()
        assert process.wait() == 0, package
        return entries


def field(package, name):
    return subprocess.check_output(["dpkg-deb", "-f", package, name], text=True).strip()


packages = {field(p, "Package"): p for p in directory.glob("*.deb")}
assert packages.keys() == names
assert len({field(p, "Version") for p in packages.values()}) == 1
assert len({field(p, "Architecture") for p in packages.values()}) == 1
payload = {name: member_map(p, "--fsys-tarfile") for name, p in packages.items()}
for name, entries in payload.items():
    assert not (forbidden & {Path(entry).name for entry in entries}), name
    if name != "fic":
        assert not any(entry.endswith(("pam_fic_factor.so", "pam_fic_ssh_stage_v2.so",
                                      "pam_fic_unlock_v2.so", "fic-unlock-mfa-v2"))
                       for entry in entries), name
    scripts = member_map(packages[name], "--ctrl-tarfile")
    required = {"preinst"} if name == "fic-session-agent" else {"preinst", "postinst", "prerm"}
    if name in ("fic", "fic-dick"):
        required.add("postrm")
    assert required <= scripts.keys(), name
    assert all(scripts[script].mode == 0o755 and scripts[script].uid == 0 for script in required), name
    print(f"{name} {field(packages[name], 'Version')} {field(packages[name], 'Architecture')} PASS")

for suffix, mode in ((r"(?:usr/)?lib/[^/]+/security/pam_fic_factor\.so", 0o644),
                     (r"(?:usr/)?lib/[^/]+/security/pam_fic_ssh_stage_v2\.so", 0o644),
                     (r"(?:usr/)?lib/[^/]+/security/pam_fic_unlock_v2\.so", 0o644),
                     (r"usr/libexec/fic/fic-unlock-mfa-v2", 0o4755)):
    matching = [(name, node) for name, node in payload["fic"].items() if re.fullmatch(suffix, name)]
    assert len(matching) == 1, suffix
    name, node = matching[0]
    assert (node.uid, node.gid, node.mode) == (0, 0, mode), name
    print(f"{name} root:root {mode:04o} PASS")

daemon_deps = field(packages["fic"], "Depends")
assert all(dep in daemon_deps for dep in ("liboath", "libfido2-1 (>= 1.15.0)", "libqrencode4", "libpam0g"))
cli_deps = field(packages["fic-cli"], "Depends")
assert "libqrencode4" in cli_deps and "libqt6" not in cli_deps
assert "libqt6concurrent6" in field(packages["fic-gui-system-qt"], "Depends")
assert "libqt6" not in field(packages["fic-gui"], "Depends")
assert field(packages["fic-gui"], "Conflicts") == "fic-gui-system-qt"
assert field(packages["fic-gui-system-qt"], "Conflicts") == "fic-gui"

components = json.loads(Path(str(packages["fic-gui"]) + ".third-party-components.json").read_text())
libraries = {entry["installed_path"]: entry for entry in components["components"]}
core = libraries["/opt/fic/qt/lib/libQt6Core.so.6"]
concurrent = libraries["/opt/fic/qt/lib/libQt6Concurrent.so.6"]
for key in ("source_package", "source_version"):
    assert core[key] == concurrent[key]
assert concurrent["installed_path"].lstrip("/") in payload["fic-gui"]
print("System and bundled QtConcurrent provenance and DEB dependencies PASS")
