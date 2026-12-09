#!/usr/bin/env bash
# Runs native passwd/SSSD against the separately validated OpenLDAP fixture.
# Arguments: driver built for the target profile, research fixture directory,
# and a new evidence directory. Optionally select individual scenario names.
set -euo pipefail

driver=$(realpath "${1:?driver}")
fixture=$(realpath "${2:?fixture directory}")
evidence=$(realpath -m "${3:?new evidence directory}")
shift 3
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
client_image=${FIC_C2_LDAP_CLIENT_IMAGE:-localhost/fic-pwh-client:trixie}
ldap_image=${FIC_C2_LDAP_SERVER_IMAGE:-localhost/fic-pwh-ldap:trixie}
mkdir "$evidence"
sha256sum "$driver" | cut -d ' ' -f1 > "$evidence/driver.sha256"

scenario() (
    local label=$1 flags=$2 expected=$3 local_plan=$4 domain_plan=$5 nonce
    local output="$evidence/$label"
    mkdir "$output"
    nonce="fic-c2-$$-$label"
    local net="$nonce-net" shared="$nonce-shared" ldap="$nonce-ldap" client="$nonce-client"
    cleanup() {
        local rc=$?
        podman rm -f "$client" "$ldap" >/dev/null 2>&1 || true
        podman volume rm "$shared" >/dev/null 2>&1 || true
        podman network rm "$net" >/dev/null 2>&1 || true
        if podman container exists "$client" || podman container exists "$ldap" ||
           podman volume exists "$shared" || podman network exists "$net"; then
            printf '%s\n' 'cleanup FAIL' > "$output/cleanup.txt"
            exit 1
        fi
        printf '%s\n' 'containers, private credential volume and internal network removed' > "$output/cleanup.txt"
        exit "$rc"
    }
    trap cleanup EXIT
    podman network create --internal "$net" >/dev/null
    podman volume create "$shared" >/dev/null
    podman run -d --name "$ldap" --network "$net" --network-alias fic-pwh-ldap         -v "$shared:/shared" "$ldap_image" >/dev/null
    podman run -d --name "$client" --network "$net"         -v "$shared:/shared" -v "$fixture:/exp:ro"         -v "$repo/packaging/deb/pam-configs:/fic-profiles:ro"         -v "$driver:/fic-driver:ro" "$client_image" sleep infinity >/dev/null
    # There is no systemd in this client to create SSSD's PID directory.
    # Keep the foreground monitor running in a detached container exec.
    podman exec "$client" sh -ec '
        for attempt in $(seq 1 90); do
            test ! -f /shared/ready || break
            sleep 1
        done
        test -f /shared/ready
        useradd -m -s /bin/bash fic-local
        install -m 0644 /shared/tls/ca.pem /etc/sssd/fic-exp-ca.pem
        install -m 0600 /exp/scripts/sssd.conf /etc/sssd/sssd.conf
        install -d -m 0755 /run/sssd
        sed -i -E "s/^(passwd|group|shadow):.*/\1: files sss/" /etc/nsswitch.conf
    ' > "$output/setup.txt" 2>&1
    podman exec -d "$client" /usr/sbin/sssd --logger=files -i
    podman exec "$client" sh -ec '
        for attempt in $(seq 1 60); do
            if getent passwd fic-domain >/dev/null; then
                ! grep -q "^fic-domain:" /etc/passwd || exit 1
                ! grep -q "^fic-domain:" /etc/shadow || exit 1
                echo "StartTLS LDAP identity resolves via SSSD and is absent from local files"
                exit 0
            fi
            sleep 1
        done
        echo "SSSD did not resolve fic-domain" >&2
        exit 1
    ' >> "$output/setup.txt" 2>&1
    podman exec "$client" dpkg-query -W libpam-modules libpam-runtime libpam-pwquality sssd-ldap passwd         > "$output/packages.txt"

    podman exec "$client" sh -ec '
        cp /fic-profiles/fic-password-quality-hook /fic-profiles/fic-password-history-hook            /fic-profiles/fic-password-history-initial-hook /usr/share/pam-configs/
        pam-auth-update --disable pwquality
        pam-auth-update --enable sss
        mkdir -p /opt/fic/config /opt/fic/db /var/lib/fic/pam-c2-gate
        touch /opt/fic/config/IDENTITY_ACCESS.conf
        /fic-driver bootstrap
    ' >> "$output/operations.txt"
    transition() {
        local request=$1 topology=$2
        podman exec "$client" sh -ec '
            /fic-driver intent "$1" "$2"
            /fic-driver apply
            /fic-driver inspect
        ' sh "${request:0:1}" "${request:1:1}" > "$output/latest.txt" 2>&1 || {
            cat "$output/latest.txt" >&2
            return 1
        }
        cat "$output/latest.txt" >> "$output/operations.txt"
        grep -Fxq "topologyClass=$topology" "$output/latest.txt"
    }
    if [[ $label == foreign-quality-before ]]; then
        podman exec "$client" pam-auth-update --enable pwquality
        podman exec "$client" sh -ec '
            getent passwd fic-domain >/dev/null
            grep pam_sss.so /etc/pam.d/common-auth
            grep pam_pwquality.so /etc/pam.d/common-password
            ! grep -q local_users_only /etc/pam.d/common-password || exit 1
            /fic-driver intent 1 0
            /fic-driver apply
            /fic-driver quality-min-length 17
            grep -xE "minlen[[:space:]]*=[[:space:]]*17" /etc/security/pwquality.conf
        ' >> "$output/operations.txt"
        printf 'PASS %s\n' "$label"
        exit 0
    fi
    if [[ $label == foreign-quality-scope || $label == foreign-history-scope ]]; then
        podman exec -i "$client" bash -se -- "$label" >> "$output/operations.txt" <<'GUEST'
snapshot() {
    files=(/etc/pam.d/common-password /var/lib/pam/password /etc/pam.d/fic-password-*
           /etc/security/pwquality.conf /etc/security/pwhistory.conf)
    sha256sum "${files[@]}"
}
refuse() {
    snapshot > /tmp/fic-before
    result=0
    "$@" || result=$?
    if [[ $result != 1 ]]; then
        echo "expected policy refusal, got exit status $result"
        exit 1
    fi
    snapshot > /tmp/fic-after
    cmp /tmp/fic-before /tmp/fic-after
    echo 'refusal preserved PAM stack, slots, profile selection and parameter files'
}
pam-auth-update --enable pwquality
pam-auth-update --disable sss
if [[ $1 == foreign-quality-scope ]]; then
    /fic-driver intent 1 0
    /fic-driver activate-quality
    /fic-driver quality-min-length 17
    pam-auth-update --enable sss
    refuse /fic-driver activate-quality
    refuse /fic-driver quality-min-length 18
    /fic-driver intent 1 1
    refuse /fic-driver activate-quality
    /fic-driver intent 0 1
    /fic-driver activate-history
    /fic-driver inspect | grep -Fx 'topologyClass=ForeignQualityPlusFicHistory'
    /fic-driver intent 0 0
    /fic-driver apply
    /fic-driver intent 1 0
    printf '\nlocal_users_only\n' >> /etc/security/pwquality.conf
    /fic-driver activate-quality
    /fic-driver quality-min-length 18
else
    external=/usr/share/pam-configs/fixture-history
    write_history_profile() {
        cat > "$external" <<'PROFILE'
Name: External History test fixture
Default: no
Priority: 900
Password-Type: Primary
Password:
PROFILE
        if [[ $1 == local ]]; then
            printf '\t%s\n' '[success=ignore perm_denied=1 default=die] pam_localuser.so' >> "$external"
        fi
        printf '\t%s pam_pwhistory.so use_authtok\n' "$2" >> "$external"
        pam-auth-update --enable fixture-history
    }
    write_history_profile all requisite
    /fic-driver intent 0 1
    /fic-driver activate-history
    pam-auth-update --enable sss
    refuse /fic-driver activate-history
    write_history_profile local optional
    refuse /fic-driver activate-history
    write_history_profile local requisite
    /fic-driver activate-history
    /fic-driver provider-option depth 7
    grep -xE 'remember[[:space:]]*=[[:space:]]*7' /etc/security/pwhistory.conf
    printf '\nlocal_users_only\n' >> /etc/security/pwquality.conf
    /fic-driver intent 1 1
    /fic-driver activate-quality
    /fic-driver activate-history
fi
/fic-driver inspect
GUEST
        if [[ $label == foreign-quality-scope ]]; then
            local_plan=local-quality-only
            domain_plan=domain-quality
        else
            local_plan=local-history
            domain_plan=domain-foreign-history
        fi
        podman exec "$client" cat /etc/pam.d/common-password > "$output/common-password"
        podman exec -i "$client" python3 - "$local_plan" "$domain_plan" \
            < "$repo/tests/integration/pam-c2/pam_c2_ldap_acceptance.py" \
            > "$output/password-results.json"
        podman exec "$client" sh -ec '
            cp /etc/pam.d/common-password /tmp/fic-external-stack
            /fic-driver intent 0 0
            /fic-driver apply
            /fic-driver rollback enable_password_history
            cmp /tmp/fic-external-stack /etc/pam.d/common-password
        ' >> "$output/operations.txt"
        printf 'PASS %s\n' "$label"
        exit 0
    fi
    if [[ $label == transitions ]]; then
        prove_transition() {
            podman exec "$client" cat /etc/pam.d/common-password > "$output/$1-common-password"
            podman exec -i "$client" python3 - --carry-domain "$2" "$3" \
                < "$repo/tests/integration/pam-c2/pam_c2_ldap_acceptance.py" \
                > "$output/$1-password-results.json"
        }
        transition 01 FicHistoryInitial
        transition 11 FicQualityPlusFicHistory
        prove_transition initial-to-consumer local-quality domain-quality
        transition 01 FicHistoryInitial
        prove_transition consumer-to-initial local-history-weak domain-history-weak
        transition 11 FicQualityPlusFicHistory
        transition 10 FicQuality
        prove_transition history-release local-quality-only domain-quality
        transition 11 FicQualityPlusFicHistory
        transition 10 FicQuality
        transition 00 None
        transition 01 FicHistoryInitial
        transition 00 None
    fi
    if [[ $label == foreign || $label == off ]]; then
        # The stock SSSD password profile consumes a prior token. This
        # fixture's working baseline uses the distro Quality producer.
        podman exec "$client" pam-auth-update --enable pwquality
        podman exec "$client" cat /etc/pam.d/common-password > "$output/baseline-common-password"
        transition 00 ForeignQuality
    fi
    transition "$flags" "$expected"
    transition "$flags" "$expected"
    grep -Fxq 'changedSystemState=0' "$output/latest.txt"
    podman exec "$client" cat /etc/pam.d/common-password > "$output/common-password"
    if [[ $local_plan != - ]]; then
        podman exec -i "$client" python3 - "$local_plan" "$domain_plan"           < "$repo/tests/integration/pam-c2/pam_c2_ldap_acceptance.py" > "$output/password-results.json"
    fi
    if [[ $label == foreign || $label == off ]]; then
        transition 00 ForeignQuality
        podman exec "$client" grep -Fxq 'Module: pwquality' /var/lib/pam/password
        podman exec "$client" cat /etc/pam.d/common-password |
            cmp - "$output/baseline-common-password"
        printf '%s\n' 'stock generated graph restored byte-for-byte' >> "$output/operations.txt"
    else
        transition 00 None
    fi
    podman exec "$client" sh -ec '! grep -q "fic-password-history-initial" /etc/pam.d/common-password'
    rm "$output/latest.txt"
    printf 'PASS %s\n' "$label"
)

for requested in "${@:-all}"; do
    case "$requested" in
      all)
        scenario history 01 FicHistoryInitial local-history-weak domain-history-weak
        scenario joint 11 FicQualityPlusFicHistory local-quality domain-quality
        scenario quality 10 FicQuality local-quality-only domain-quality
        scenario off 00 ForeignQuality local-none domain-none
        scenario foreign 01 ForeignQualityPlusFicHistory local-history domain-history
        scenario transitions 00 None - -
        ;;
      history) scenario history 01 FicHistoryInitial local-history-weak domain-history-weak ;;
      joint) scenario joint 11 FicQualityPlusFicHistory local-quality domain-quality ;;
      quality) scenario quality 10 FicQuality local-quality-only domain-quality ;;
      off) scenario off 00 ForeignQuality local-none domain-none ;;
      foreign) scenario foreign 01 ForeignQualityPlusFicHistory local-history domain-history ;;
      foreign-quality-before) scenario foreign-quality-before 10 ForeignQuality - - ;;
      foreign-quality-scope|foreign-history-scope) scenario "$requested" 00 ForeignQuality - - ;;
      transitions) scenario transitions 00 None - - ;;
      *) echo "Unknown scenario: $requested" >&2; exit 2 ;;
    esac
done
