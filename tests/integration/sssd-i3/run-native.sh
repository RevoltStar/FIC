#!/usr/bin/env bash
set -euo pipefail
[[ $# == 2 ]] || { echo 'usage: run-native.sh IMAGE PLATFORM'; exit 2; }
image=$1 platform=$2
case "$platform" in debian-12|debian-13|ubuntu-24.04|ubuntu-26.04|alt-p11);; *) exit 2;; esac
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
build="$repo/build-sssd-i3/$platform"
mkdir -p "$build/native"
rm -f "$build/native/completion.json"
python3 "$repo/tests/integration/sssd-i3/source-manifest.py" > "$build/source-manifest.json"
docker run --rm --network none -v "$repo:/src:ro" -v "$build:/build:rw" "$image" sh -ec 'cmake -S /src/tests/integration/sssd-i3 -B /build -DFIC_TARGET_PLATFORM="$1" >/build/configure.log; cmake --build /build --target sssd_i3_probe -j2 >/build/build.log 2>&1' sh "$platform"
container="fic-sssd-i3-$platform-$$"
finish() {
 docker exec "$container" tar -C /run/sssd-research-out -cf - . 2>/dev/null | tar -C "$build/native" -xf - || true
 docker rm -f "$container" >/dev/null 2>&1 || true
}
trap finish EXIT
docker run -d --name "$container" --privileged --cgroupns=private --network none --tmpfs /run --tmpfs /tmp -e container=docker -e FIC_SSSD_RESEARCH=1 -e FIC_SSSD_HOST_MNT="$(stat -Lc %i /proc/self/ns/mnt)" "$image" >/dev/null
docker inspect "$container" > "$build/native/container.json"
python3 - "$build/native/container.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))[0];h=c['HostConfig']
assert h['NetworkMode']=='none' and h['CgroupnsMode']=='private' and not h['PidMode'] and h['IpcMode']!='host'
assert not h['Binds'] and not h['PortBindings'] and all(m['Type']=='tmpfs' and m['Destination'] in ('/run','/tmp') for m in c['Mounts'])
PY
docker exec "$container" timeout 60 sh -ec 'until systemctl show-environment >/dev/null 2>&1; do sleep .1; done; systemctl is-system-running --wait >/dev/null 2>&1 || true; mkdir -p /run/sssd-research-out'
docker cp "$build/sssd_i3_probe" "$container:/usr/local/bin/sssd-i3-probe"
docker cp "$repo/tests/integration/sssd-research/common.py" "$container:/usr/local/bin/common.py"
docker cp "$repo/tests/integration/sssd-research/r2_auth.py" "$container:/usr/local/bin/r2_auth.py"
docker cp "$repo/tests/integration/sssd-research/ldap_fixture.py" "$container:/usr/local/bin/ldap_fixture.py"
docker cp "$repo/tests/integration/sssd-research/pam-probe.py" "$container:/usr/local/bin/pam-probe.py"
case "${FIC_SSSD_I3_SCENARIO:-}" in
 shared-boundary) native_script=shared_boundary.py ;;
 '') native_script=native.py ;;
 *) echo 'unknown SSSD I3 native scenario' >&2; exit 2 ;;
esac
docker cp "$repo/tests/integration/sssd-i3/$native_script" "$container:/usr/local/bin/native.py"
docker exec "$container" python3 /usr/local/bin/native.py "$platform"

python3 "$repo/tests/integration/sssd-i3/source-manifest.py" check "$build/source-manifest.json"
docker exec "$container" cat /run/sssd-research-out/results.json > "$build/native/results.json"
python3 - "$build" <<'PY_NATIVE_DIGESTS'
import hashlib,json,sys
from pathlib import Path
p=Path(sys.argv[1]);r=p/'native'
(r/'completion.json').write_text(json.dumps({'exit_code':0,'source_sha256':json.loads((p/'source-manifest.json').read_text()),'probe_sha256':hashlib.sha256((p/'sssd_i3_probe').read_bytes()).hexdigest(),'report_sha256':hashlib.sha256((r/'results.json').read_bytes()).hexdigest()},indent=2)+'\n')
PY_NATIVE_DIGESTS
