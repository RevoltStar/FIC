#!/usr/bin/env bash
# Native Debian 13 acceptance for the production system MFA PAM core.
# Builds inside a disposable container and runs the REAL pam-auth-update,
# libpam providers and the production backend. Never run on the host.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
IMAGE="${FIC_MFA_IMAGE:-localhost/fic-d13-mfa-runtime:local}"
EVIDENCE="${1:-$ROOT_DIR/docs/native-mfa-d13/$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$EVIDENCE"

docker run --rm \
    -v "$ROOT_DIR:/src:ro" \
    -v "$EVIDENCE:/evidence" \
    -e DEBIAN_FRONTEND=noninteractive \
    "$IMAGE" bash -lc '
set -euo pipefail
cmake -S /src -B /build -DFIC_TARGET_PLATFORM=debian-13 >/evidence/configure.log
cmake --build /build -j"$(nproc)" \
    --target fic_system_mfa_core_driver fic_mfa_auth_probe \
             pam_fic_unlock_totp pam_fic_unlock_stage pam_fic_mfa_session fic-unlock-totp \
             pam_system_mfa_topology_tests pam_control_flow_analyzer_tests d13_empty_password_ownership_tests \
    >/evidence/build.log 2>&1
/build/tests/pam_system_mfa_topology_tests | tee /evidence/unit-topology.log
/build/tests/pam_control_flow_analyzer_tests | tee /evidence/unit-analyzer.log

# Immutable bridge resources, normally installed by the real fic DEB. This
# core-only fixture does not install DE packages or claim a GUI unlock result.
install -d -m 0755 /usr/libexec/fic /opt/fic/share/unlock-pam
install -m 4755 /build/fic/fic-unlock-totp /usr/libexec/fic/fic-unlock-totp
install -m 0644 /build/fic/pam_fic_unlock_totp.so \
    /usr/lib/x86_64-linux-gnu/security/pam_fic_unlock_totp.so
install -m 0644 /build/fic/pam_fic_unlock_stage.so /usr/lib/x86_64-linux-gnu/security/pam_fic_unlock_stage.so
install -m 0644 /build/fic/pam_fic_mfa_session.so /usr/lib/x86_64-linux-gnu/security/pam_fic_mfa_session.so
install -d -m 0755 /opt/fic/db/unlock-pam /opt/fic/db/unlock-pam-password
install -m 0644 /src/fic/src/resources/pam/fic-unlock-totp \
    /opt/fic/share/unlock-pam/fic-unlock-totp

export FIC_MFA_DRIVER=/build/tests/fic_system_mfa_core_driver
export FIC_MFA_AUTH_PROBE=/build/tests/fic_mfa_auth_probe
export FIC_MFA_PACKAGING=/src/packaging/deb
rc=0
FIC_PACKAGE_LIFECYCLE_NATIVE=1 /build/tests/d13_empty_password_ownership_tests
for strategy in preauth_required authsucc preauth_requisite; do
    export FIC_MFA_STRATEGY="$strategy"
    unset FIC_MFA_SCENARIO
    export FIC_MFA_SECRET="$(python3 - <<PY
import base64,secrets
print(base64.b32encode(secrets.token_bytes(20)).decode().rstrip("="))
PY
)"
    /build/tests/fic_system_mfa_core_driver reset >/dev/null 2>&1 || true
    mkdir -p "/evidence/$strategy"
    FIC_MFA_EVIDENCE="/evidence/$strategy" \
        python3 /src/tests/integration/pam-mfa-d13/system_mfa_native.py || rc=1
done

# Independent empty-password slot, with the production unlock envelopes.
export FIC_MFA_SCENARIO=empty-password
/build/tests/fic_system_mfa_core_driver reset >/dev/null 2>&1 || true
mkdir -p /evidence/empty-password
FIC_MFA_EVIDENCE=/evidence/empty-password \
    python3 /src/tests/integration/pam-mfa-d13/system_mfa_native.py || rc=1
/build/tests/fic_system_mfa_core_driver reset-unlock >/dev/null 2>&1 || true

# Dedicated SSSD topology scenario (stock sss -> derivative -> stock), with a
# third-party profile preserved across apply/release.
export FIC_MFA_SCENARIO=sssd
export FIC_MFA_STRATEGY=sssd
/build/tests/fic_system_mfa_core_driver reset >/dev/null 2>&1 || true
mkdir -p /evidence/sssd
FIC_MFA_EVIDENCE=/evidence/sssd \
    python3 /src/tests/integration/pam-mfa-d13/system_mfa_native.py || rc=1
exit "$rc"
'
echo "Native evidence: $EVIDENCE"
