#!/usr/bin/env bash
set -euo pipefail
# Package directory metadata must not inherit a developer's group-writable
# umask: authentication resources are admitted only through root-controlled paths.
umask 022

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/packaging/lib/version-contract.sh"
fic_configure_product_version "$@"
PACKAGE_VERSION="$FIC_PACKAGE_VERSION"
FIC_BUILD_COMMIT="${FIC_BUILD_COMMIT:-unknown}"
FIC_RELEASE_TAG="${FIC_RELEASE_TAG:-none}"
FIC_RELEASE_BUILD="${FIC_RELEASE_BUILD:-OFF}"
case "$FIC_RELEASE_BUILD" in
    1|ON|on|TRUE|true|YES|yes)
        FIC_EXPECTED_BUILD_KIND=release
        ;;
    *)
        FIC_EXPECTED_BUILD_KIND=development
        ;;
esac
FIC_PACKAGING_TARGET_PLATFORM="${FIC_PACKAGING_TARGET_PLATFORM:-debian-12}"
case "$FIC_PACKAGING_TARGET_PLATFORM" in
    debian-12)
        DEFAULT_PACKAGE_DISTRO_TAG="debian12"
        ;;
    debian-13)
        DEFAULT_PACKAGE_DISTRO_TAG="debian13"
        ;;
    ubuntu-24.04)
        DEFAULT_PACKAGE_DISTRO_TAG="ubuntu2404"
        ;;
    ubuntu-26.04)
        DEFAULT_PACKAGE_DISTRO_TAG="ubuntu2604"
        ;;
    *)
        echo "Unsupported Debian-family packaging platform: $FIC_PACKAGING_TARGET_PLATFORM" >&2
        exit 1
        ;;
esac
PACKAGE_DISTRO_TAG="${PACKAGE_DISTRO_TAG:-$DEFAULT_PACKAGE_DISTRO_TAG}"
DIST_DIR="${DIST_DIR:-$ROOT_DIR/dist}"
STAGING_BASE="${STAGING_BASE:-$(mktemp -d /tmp/fic-deb-XXXXXX)}"
BUILD_ROOT="${BUILD_ROOT:-$ROOT_DIR/build-linux}"
ARCH="$(dpkg --print-architecture)"
DEB_COMPRESSOR="${DEB_COMPRESSOR:-gzip}"
GUI_QT_BUNDLE_ROOT="/opt/fic/qt"

source "$ROOT_DIR/packaging/lib/build-resources.sh"
source "$ROOT_DIR/packaging/lib/gui-runtime-compliance.sh"
fic_configure_build_resources
fic_apply_build_priority

FIC_SRC_DIR="$ROOT_DIR/fic"
FIC_SESSION_AGENT_SRC_DIR="$ROOT_DIR/fic-session-agent"
FIC_DICK_SRC_DIR="$ROOT_DIR/fic-dick"
FIC_CLI_SRC_DIR="$ROOT_DIR/fic-cli"
FIC_GUI_SRC_DIR="$ROOT_DIR/fic-gui"
FIC_PRELOGIN_SRC_DIR="$ROOT_DIR/fic-prelogin"

FIC_BUILD_DIR="$BUILD_ROOT/fic"
FIC_SESSION_AGENT_BUILD_DIR="$BUILD_ROOT/fic-session-agent"
FIC_DICK_BUILD_DIR="$BUILD_ROOT/fic-dick"
FIC_CLI_BUILD_DIR="$BUILD_ROOT/fic-cli"
FIC_GUI_BUILD_DIR="$BUILD_ROOT/fic-gui"
FIC_PRELOGIN_BUILD_DIR="$BUILD_ROOT/fic-prelogin"

cleanup() {
    rm -rf "$STAGING_BASE"
}

trap cleanup EXIT

require_command() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Missing required command: $1" >&2
        exit 1
    fi
}

verify_built_binary() {
    local binary_path="$1"
    local component="$2"
    local version_output
    local actual_component
    local actual_version
    local remainder
    local build_info
    local expected

    version_output="$("$binary_path" --version)"
    read -r actual_component actual_version remainder <<< "$version_output"
    if [ "$actual_component" != "$component" ] ||
       [ "$actual_version" != "$FIC_PRODUCT_VERSION" ]; then
        echo "Version mismatch for $binary_path: $version_output" >&2
        exit 1
    fi

    build_info="$("$binary_path" --build-info)"
    for expected in \
        "component=$component" \
        "product_version=$FIC_PRODUCT_VERSION" \
        "build_kind=$FIC_EXPECTED_BUILD_KIND" \
        "build_commit=$FIC_BUILD_COMMIT" \
        "release_tag=$FIC_RELEASE_TAG"; do
        if ! grep -Fqx "$expected" <<< "$build_info"; then
            echo "Build-info mismatch for $binary_path: missing $expected" >&2
            exit 1
        fi
    done
}

verify_deb_metadata() {
    local package_path="$1"
    local expected_name="$2"
    local actual_name
    local actual_version

    actual_name="$(dpkg-deb -f "$package_path" Package)"
    actual_version="$(dpkg-deb -f "$package_path" Version)"
    if [ "$actual_name" != "$expected_name" ] ||
       [ "$actual_version" != "$PACKAGE_VERSION" ]; then
        echo "DEB metadata mismatch for $package_path: $actual_name $actual_version" >&2
        exit 1
    fi
}

verify_deb_gui_compliance_metadata() {
    local package_path="$1"
    local dependency

    while IFS= read -r dependency; do
        dependency="$(printf '%s' "$dependency" | sed 's/^[[:space:]]*//')"
        case "$dependency" in
            libqt5*|libqt6*|qt5-*|qt6-*)
                echo "Bundled fic-gui package retains a system Qt dependency: $dependency" >&2
                return 1
                ;;
        esac
    done < <(dpkg-deb -f "$package_path" Depends | tr ',' '\n')
}

append_unique_line() {
    local file_path="$1"
    local value="$2"

    if [ -z "$value" ]; then
        return 0
    fi

    touch "$file_path"
    if ! grep -Fxq "$value" "$file_path"; then
        printf '%s\n' "$value" >> "$file_path"
    fi
}

build_deb_package() {
    local package_root="$1"
    local output_deb="$2"

    dpkg-deb \
        -Z"$DEB_COMPRESSOR" \
        --root-owner-group \
        --build "$package_root" "$output_deb" >&2
}

write_platform_trust_triggers() {
    local package_root="$1"
    local fic_binary="$2"
    local candidate_path

    : > "$package_root/DEBIAN/triggers"
    while IFS= read -r candidate_path; do
        [ -n "$candidate_path" ] || continue
        append_unique_line \
            "$package_root/DEBIAN/triggers" \
            "interest-noawait $candidate_path"
    done < <("$fic_binary" --trust-list-platform-paths)

    if [ ! -s "$package_root/DEBIAN/triggers" ]; then
        echo "Compiled platform profile has no trust-sync paths" >&2
        exit 1
    fi
}

copy_tree_contents() {
    local source_dir="$1"
    local target_dir="$2"

    mkdir -p "$target_dir"
    if [ -d "$source_dir" ]; then
        cp -a "$source_dir"/. "$target_dir"/
    fi
}

find_qt_plugin_dir() {
    if command -v qtpaths6 >/dev/null 2>&1; then
        qtpaths6 --query QT_INSTALL_PLUGINS 2>/dev/null && return 0
    fi

    if command -v qtpaths >/dev/null 2>&1; then
        qtpaths --query QT_INSTALL_PLUGINS 2>/dev/null && return 0
    fi

    if command -v qmake6 >/dev/null 2>&1; then
        qmake6 -query QT_INSTALL_PLUGINS 2>/dev/null && return 0
    fi

    if command -v qmake >/dev/null 2>&1; then
        qmake -query QT_INSTALL_PLUGINS 2>/dev/null && return 0
    fi

    return 1
}

detect_binary_depends() {
    local binary_path resolved_path work output deps
    local binaries=()
    for binary_path in "$@"; do
        resolved_path="$(realpath -e -- "$binary_path")" || return 1
        binaries+=("$resolved_path")
    done
    [ "${#binaries[@]}" -gt 0 ] || return 1

    # dpkg-shlibdeps requires a source-package context even for -O. Never
    # turn failed analysis into a package with incomplete runtime dependencies.
    work="$(mktemp -d "$STAGING_BASE/binary-shlibdeps-XXXXXX")" || return 1
    mkdir -p "$work/debian" || { rm -rf "$work"; return 1; }
    cat > "$work/debian/control" <<'EOF'
Source: fic-runtime-analysis

Package: fic-runtime-analysis
Architecture: any
Description: temporary dependency analysis package
EOF
    if ! output="$(cd "$work" && dpkg-shlibdeps -O "${binaries[@]}")"; then
        echo "Failed to derive runtime dependencies for: ${binaries[*]}" >&2
        rm -rf "$work"
        return 1
    fi
    rm -rf "$work"
    deps="$(printf '%s\n' "$output" | sed -n 's/^shlibs:Depends=//p')"
    if [ -z "$deps" ]; then
        echo "Empty runtime dependency analysis for: ${binaries[*]}" >&2
        return 1
    fi

    printf '%s' "$deps"
}

sanitize_gui_depends() {
    local raw_depends="$1"
    local sanitized

    sanitized="$(
        printf '%s\n' "$raw_depends" |
        tr ',' '\n' |
        sed 's/^[[:space:]]*//; s/[[:space:]]*$//' |
        sed '/^$/d' |
        grep -Evi '^(libqt5|libqt6|qt5-|qt6-)' || true
    )"

    sanitized="$(printf '%s\n' "$sanitized" | paste -sd, - | sed 's/,/, /g; s/^, //; s/, $//')"

    if [ -z "$sanitized" ]; then
        sanitized="libc6, libstdc++6"
    fi

    printf '%s' "$sanitized"
}

detect_gui_depends() {
    local package_root="$1"
    local binaries=("$FIC_GUI_BUILD_DIR/fic-gui")
    local elf_file
    local deps
    local shlibdeps_work
    local shlibdeps_output
    local shlibdeps_error

    while IFS= read -r elf_file; do
        binaries+=("$elf_file")
    done < <(
        python3 - "$package_root/usr/share/doc/fic-gui/third-party-components.json" <<'PY'
import json
import sys

manifest = json.load(open(sys.argv[1], encoding="utf-8"))
for source_path in sorted({entry["source_path"] for entry in manifest["components"]}):
    print(source_path)
PY
    )

    shlibdeps_work="$(mktemp -d "$STAGING_BASE/gui-shlibdeps-XXXXXX")"
    shlibdeps_error="$shlibdeps_work/error"
    mkdir -p "$shlibdeps_work/debian"
    cat > "$shlibdeps_work/debian/control" <<'EOF'
Source: fic-gui-runtime

Package: fic-gui-runtime
Architecture: any
Description: temporary dependency analysis package
EOF
    if ! shlibdeps_output="$(
        cd "$shlibdeps_work"
        dpkg-shlibdeps \
            --ignore-missing-info \
            -O \
            "${binaries[@]}" 2>"$shlibdeps_error"
    )"; then
        cat "$shlibdeps_error" >&2
        rm -rf "$shlibdeps_work"
        return 1
    fi
    deps="$(printf '%s\n' "$shlibdeps_output" | sed -n 's/^shlibs:Depends=//p')"
    rm -rf "$shlibdeps_work"
    if [ -z "$deps" ]; then
        echo "Failed to derive system dependencies for bundled fic-gui runtime" >&2
        exit 1
    fi
    sanitize_gui_depends "$deps"
}

join_depends() {
    local result=""
    local part

    for part in "$@"; do
        if [ -n "$part" ]; then
            if [ -n "$result" ]; then
                result+=", "
            fi
            result+="$part"
        fi
    done

    printf '%s' "$result"
}

init_package_root() {
    local package_name="$1"
    local package_root="$STAGING_BASE/${package_name}_${PACKAGE_VERSION}_${ARCH}"

    rm -rf "$package_root"
    mkdir -p "$package_root/DEBIAN"
    chmod 0755 "$package_root/DEBIAN"

    printf '%s' "$package_root"
}

write_control_file() {
    local package_root="$1"
    local package_name="$2"
    local depends="$3"
    local description="$4"
    local recommends="${5:-}"
    local conflicts="${6:-}"
    local installed_size

    installed_size="$(du -sk "$package_root" | awk '{print $1}')"

    cat > "$package_root/DEBIAN/control" <<EOF
Package: ${package_name}
Version: ${PACKAGE_VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: FIC Maintainers <maintainers@example.com>
Depends: ${depends}
Installed-Size: ${installed_size}
Description: ${description}
EOF

    if [ -n "$conflicts" ]; then
        printf 'Conflicts: %s\n' "$conflicts" >> "$package_root/DEBIAN/control"
    fi
    if [ -n "$recommends" ]; then
        sed -i "/^Installed-Size:/i Recommends: ${recommends}" "$package_root/DEBIAN/control"
    fi
}

write_common_preinst() {
    local package_root="$1"


    cat > "$package_root/DEBIAN/preinst" <<'EOF'
#!/bin/sh
set -e

if ! getent group fic >/dev/null 2>&1; then
    groupadd --system fic
fi

exit 0
EOF

    chmod 0755 "$package_root/DEBIAN/preinst"
}

write_fic_mfa_maintainer_script() {
    local script="$ROOT_DIR/packaging/deb/lifecycle/fic.$2"
    local mfa_v2=no
    if [[ "$FIC_PACKAGING_TARGET_PLATFORM" == debian-13 ]]; then
        mfa_v2=yes
    fi
    sed "s/@FIC_PACKAGE_MFA_V2@/$mfa_v2/g" "$script" > "$1/DEBIAN/$2"
    chmod 0755 "$1/DEBIAN/$2"
}

write_fic_preinst() {
    install -m 0755 "$ROOT_DIR/packaging/deb/lifecycle/fic-dick.preinst" "$1/DEBIAN/preinst"
}

write_common_postinst() {
    cat > "$1/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -eu
# Auxiliary packages never rewrite shared policy/incident/journal metadata.
exit 0
EOF
    chmod 0755 "$1/DEBIAN/postinst"
}

write_symlink_postinst() {
    local client_paths
    case "$2:$3" in
        fic-cli:/opt/fic/bin/fic-cli) client_paths='/opt/fic/bin/fic-cli' ;;
        fic-gui-system-qt:/opt/fic/bin/fic-gui) client_paths='/opt/fic/bin/fic-gui' ;;
        fic-gui:/opt/fic/bin/fic-gui) client_paths='/opt/fic/bin/fic-gui /opt/fic/bin/fic-gui.real' ;;
        *) echo 'Unknown private client package' >&2; return 1 ;;
    esac
    cat > "$1/DEBIAN/postinst" <<EOF
#!/bin/sh
set -eu
case "\${1:-}" in
    configure) ;;
    abort-upgrade|abort-remove|abort-deconfigure) exit 0 ;;
    *) echo 'FIC: unsupported client postinst action' >&2; exit 1 ;;
esac
# dpkg-deb --root-owner-group intentionally keeps archive IDs root:root.
# Validate the complete, fixed path set before changing any metadata. Root
# ownership and non-writable parents exclude unprivileged replacement races;
# reject symlinks and hardlinked payloads rather than following foreign state.
for directory in /opt /opt/fic /opt/fic/bin; do
    [ -d "\$directory" ] && [ ! -L "\$directory" ] &&
        [ "\$(stat -c '%u' "\$directory")" = 0 ] &&
        [ \$((0\$(stat -c '%a' "\$directory") & 022)) -eq 0 ] || {
        echo "FIC: unsafe client parent: \$directory" >&2; exit 1;
    }
done
for client in $client_paths; do
    [ -f "\$client" ] && [ ! -L "\$client" ] &&
        [ "\$(stat -c '%u:%h' "\$client")" = 0:1 ] &&
        [ \$((0\$(stat -c '%a' "\$client") & 022)) -eq 0 ] || {
        echo "FIC: unsafe client payload: \$client" >&2; exit 1;
    }
done
chown root:fic /opt/fic /opt/fic/bin
chmod 2750 /opt/fic /opt/fic/bin
chown root:fic $client_paths
chmod 0750 $client_paths
ln -sfn "$3" "/bin/${3##*/}"
EOF
    chmod 0755 "$1/DEBIAN/postinst"
}

write_system_integration_postinst() {
    write_common_postinst "$1"
}

write_system_integration_symlink_postinst() {
    local d13=no
    if [[ "$FIC_PACKAGING_TARGET_PLATFORM" == debian-13 ]]; then d13=yes; fi
    sed -e "s/@FIC_D13_EMPTY_PASSWORD_HOOK@/$d13/" -e "s/@FIC_PACKAGE_MFA_V2@/$d13/" \
        "$ROOT_DIR/packaging/deb/lifecycle/fic.postinst" > "$1/DEBIAN/postinst"
    chmod 0755 "$1/DEBIAN/postinst"
}
write_symlink_prerm() {
    local package_root="$1"
    local command_name="$2"
    local target_path="$3"

    cat > "$package_root/DEBIAN/prerm" <<EOF
#!/bin/sh
set -e

if [ "\$1" = "remove" ] && [ -L "/bin/$command_name" ] && [ "\$(readlink -f "/bin/$command_name")" = "$target_path" ]; then
    rm -f "/bin/$command_name"
fi

exit 0
EOF

    chmod 0755 "$package_root/DEBIAN/prerm"
}

write_system_integration_symlink_prerm() {
    install -m 0755 "$ROOT_DIR/packaging/deb/lifecycle/fic.prerm" "$1/DEBIAN/prerm"
}

write_fic_dick_postinst() {
    install -m 0755 "$ROOT_DIR/packaging/deb/lifecycle/fic-dick.postinst" "$1/DEBIAN/postinst"
}

write_fic_dick_prerm() {
    install -m 0755 "$ROOT_DIR/packaging/deb/lifecycle/fic-dick.prerm" "$1/DEBIAN/prerm"
}

build_project() {
    local source_dir="$1"
    local build_dir="$2"
    local cmake_args=(
        -DCMAKE_BUILD_TYPE=Release
        -DFIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA=OFF
        "-DFIC_PRODUCT_VERSION=$FIC_PRODUCT_VERSION"
        "-DFIC_BUILD_COMMIT=$FIC_BUILD_COMMIT"
        "-DFIC_RELEASE_TAG=$FIC_RELEASE_TAG"
        "-DFIC_RELEASE_BUILD=$FIC_RELEASE_BUILD"
    )

    if [[ "$source_dir" == "$FIC_SRC_DIR" || "$source_dir" == "$FIC_CLI_SRC_DIR" || "$source_dir" == "$FIC_GUI_SRC_DIR" ]]; then
        cmake_args+=(
            "-DFIC_TARGET_PLATFORM=$FIC_PACKAGING_TARGET_PLATFORM"
        )
    fi

    cmake -S "$source_dir" -B "$build_dir" "${cmake_args[@]}"
    cmake --build "$build_dir" --parallel "$BUILD_JOBS"
}

install_cmake_component() {
    local build_dir="$1"
    local component="$2"
    local package_root="$3"

    DESTDIR="$package_root" cmake --install "$build_dir" --component "$component" >&2
}

install_fic_pam_profiles() {
    local package_root="$1"
    local profile
    local profile_dir="$package_root/usr/share/pam-configs"

    mkdir -p "$profile_dir"
    for profile in fic-faillock-notify fic-faillock-authfail \
        fic-faillock-preauth-required fic-faillock-authsucc \
        fic-faillock-hook-preauth fic-faillock-hook-authfail \
        fic-faillock-hook-authsucc fic-faillock-hook-account \
        fic-incident-access \
        fic-pwquality fic-pwhistory \
        fic-password-quality-hook fic-password-history-hook \
        fic-password-history-initial-hook; do
        install -m 0644 \
            "$ROOT_DIR/packaging/deb/pam-configs/$profile" \
            "$profile_dir/$profile"
    done
    if [[ "$FIC_PACKAGING_TARGET_PLATFORM" == debian-13 ]]; then
        install -m 0644 "$ROOT_DIR/packaging/deb/pam-configs/fic-empty-password-hook" "$profile_dir/"
    fi
}

install_fic_pam_slots() {
    local package_root="$1"
    local slot
    local slot_dir="$package_root/etc/pam.d"

    mkdir -p "$slot_dir"
    for slot in fic-faillock-preauth fic-faillock-authfail \
        fic-faillock-authsucc fic-faillock-account \
        fic-password-quality fic-password-history \
        fic-password-history-initial; do
        install -m 0644 \
            "$ROOT_DIR/packaging/deb/pam-slots/$slot" \
            "$slot_dir/$slot"
    done
    cat > "$package_root/DEBIAN/conffiles" <<'EOF'
/etc/pam.d/fic-faillock-preauth
/etc/pam.d/fic-faillock-authfail
/etc/pam.d/fic-faillock-authsucc
/etc/pam.d/fic-faillock-account
/etc/pam.d/fic-password-quality
/etc/pam.d/fic-password-history
/etc/pam.d/fic-password-history-initial
EOF
    if [[ "$FIC_PACKAGING_TARGET_PLATFORM" == debian-13 ]]; then
        install -m 0644 "$ROOT_DIR/packaging/deb/pam-slots/fic-empty-password" "$slot_dir/"
        printf '%s\n' '/etc/pam.d/fic-empty-password' >> "$package_root/DEBIAN/conffiles"
    fi
}

build_fic_dick_package() {
    local package_name="fic-dick"
    local package_root
    local binary_depends
    local package_depends
    local output_deb

    package_root="$(init_package_root "$package_name")"
    output_deb=\
"$DIST_DIR/${package_name}_${PACKAGE_VERSION}_${PACKAGE_DISTRO_TAG}_${ARCH}.deb"

    install_cmake_component "$FIC_DICK_BUILD_DIR" fic-dick "$package_root"
    # Kept by the existing dependency package until main FIC removal finishes.
    # Infrastructure proofs only; no policy/MutationJournal engine is linked.
    install -m 0755 "$FIC_BUILD_DIR/fic-package-infrastructure" "$package_root/opt/fic/bin/fic-package-infrastructure"

    binary_depends="$(detect_binary_depends "$package_root/opt/fic/bin/fic-dick" \
        "$package_root/opt/fic/bin/fic-package-infrastructure")" || return 1
    package_depends="$(join_depends "$binary_depends" "udev" "systemd" "util-linux")"

    write_control_file \
        "$package_root" \
        "$package_name" \
        "$package_depends" \
        "Free Integrity Control device collector binary"

    write_fic_preinst "$package_root"
    write_fic_dick_postinst "$package_root"
    write_fic_dick_prerm "$package_root"
    install -m 0755 "$ROOT_DIR/packaging/deb/lifecycle/fic-dick.postrm" "$package_root/DEBIAN/postrm"

    rm -f "$output_deb"
    build_deb_package "$package_root" "$output_deb"
    printf '%s\n' "$output_deb"
}

build_fic_cli_package() {
    local package_name="fic-cli"
    local package_root
    local binary_depends
    local package_depends
    local output_deb

    package_root="$(init_package_root "$package_name")"
    output_deb="$DIST_DIR/${package_name}_${PACKAGE_VERSION}_${PACKAGE_DISTRO_TAG}_${ARCH}.deb"

    install_cmake_component "$FIC_CLI_BUILD_DIR" fic-cli "$package_root"
    chmod 0750 "$package_root/opt/fic/bin/fic-cli"
    sed -i 's/\r$//' "$package_root/usr/share/bash-completion/completions/fic-cli"

    binary_depends="$(detect_binary_depends "$package_root/opt/fic/bin/fic-cli")" || return 1
    package_depends="$(join_depends "$binary_depends" "fic (= ${PACKAGE_VERSION})")"

    write_control_file \
        "$package_root" \
        "$package_name" \
        "$package_depends" \
        "Free Integrity Control terminal client"

    write_common_preinst "$package_root"
    write_symlink_postinst "$package_root" "fic-cli" "/opt/fic/bin/fic-cli"
    write_symlink_prerm "$package_root" "fic-cli" "/opt/fic/bin/fic-cli"

    rm -f "$output_deb"
    build_deb_package "$package_root" "$output_deb"

    printf '%s\n' "$output_deb"
}

build_fic_session_agent_package() {
    local package_name="fic-session-agent"
    local package_root
    local binary_depends
    local output_deb

    package_root="$(init_package_root "$package_name")"
    output_deb="$DIST_DIR/${package_name}_${PACKAGE_VERSION}_${PACKAGE_DISTRO_TAG}_${ARCH}.deb"

    install_cmake_component "$FIC_SESSION_AGENT_BUILD_DIR" fic-session-agent "$package_root"
    chmod 0755 "$package_root/usr/libexec/fic"
    chmod 0755 "$package_root/usr/libexec/fic/fic-session-agent"
    chmod 0755 "$package_root/usr/libexec/fic/fic-xfconf-inspect"

    binary_depends="$(detect_binary_depends \
        "$package_root/usr/libexec/fic/fic-session-agent")" || return 1
    helper_depends="$(detect_binary_depends \
        "$package_root/usr/libexec/fic/fic-xfconf-inspect")" || return 1
    binary_depends="$(join_depends "$binary_depends" "$helper_depends")"

    write_control_file \
        "$package_root" \
        "$package_name" \
        "$binary_depends" \
        "Free Integrity Control graphical session agent package"

    cat >> "$package_root/DEBIAN/control" <<EOF
Replaces: fic (<< ${PACKAGE_VERSION})
Breaks: fic (<< ${PACKAGE_VERSION})
EOF

    write_common_preinst "$package_root"

    rm -f "$output_deb"
    build_deb_package "$package_root" "$output_deb"

    printf '%s\n' "$output_deb"
}

build_fic_package() {
    local package_name="fic"
    local package_root
    local binary_depends
    local package_depends
    local output_deb
    local data_dir

    package_root="$(init_package_root "$package_name")"
    output_deb="$DIST_DIR/${package_name}_${PACKAGE_VERSION}_${PACKAGE_DISTRO_TAG}_${ARCH}.deb"

    install_cmake_component "$FIC_BUILD_DIR" fic "$package_root"
    rm -f "$package_root/opt/fic/bin/fic-package-infrastructure"
    install_fic_pam_profiles "$package_root"
    install_fic_pam_slots "$package_root"
    mkdir -p "$package_root/opt/fic/log"
    mkdir -p "$package_root/opt/fic/notify"

    local -a fic_dependency_binaries=("$package_root/opt/fic/bin/fic")
    local elf
    while IFS= read -r -d '' elf; do
        fic_dependency_binaries+=("$elf")
    done < <(find "$package_root" -path '*/security/pam_fic_*.so' -type f -print0)
    if [[ -f "$package_root/usr/libexec/fic/fic-unlock-mfa-v2" ]]; then
        fic_dependency_binaries+=("$package_root/usr/libexec/fic/fic-unlock-mfa-v2")
    fi
    binary_depends="$(detect_binary_depends "${fic_dependency_binaries[@]}")" || return 1
    if [[ "$FIC_PACKAGING_TARGET_PLATFORM" == debian-13 ]]; then
        # libfido2's API symbols alone can yield a lower shlibs minimum than
        # the provider behavior qualified by FIC.
        local fido_minimum
        fido_minimum="$(sed -nE 's/(^|.*, )libfido2-1 \(>= ([^)]*)\).*/\2/p' <<<"$binary_depends")"
        if [[ -z "$fido_minimum" ]]; then
            binary_depends="$(join_depends "$binary_depends" "libfido2-1 (>= 1.15.0)")"
        elif dpkg --compare-versions "$fido_minimum" lt 1.15.0; then
            binary_depends="$(sed -E 's/(^|, )libfido2-1 \(>= [^)]*\)/\1libfido2-1 (>= 1.15.0)/' <<<"$binary_depends")"
        fi
    fi
    package_depends="$(join_depends "$binary_depends" "fic-dick (= ${PACKAGE_VERSION})" "libnotify-bin" "util-linux" "nftables" "libpam-runtime" "libpam-modules" "libpam-pwquality")"

    write_control_file \
        "$package_root" \
        "$package_name" \
        "$package_depends" \
        "Free Integrity Control daemon package with runtime data" \
        "fic-session-agent (= ${PACKAGE_VERSION})"

    write_fic_mfa_maintainer_script "$package_root" preinst
    write_platform_trust_triggers "$package_root" "$FIC_BUILD_DIR/fic"
    write_system_integration_symlink_postinst "$package_root" "fic" "/opt/fic/bin/fic"
    write_system_integration_symlink_prerm "$package_root" "fic" "/opt/fic/bin/fic"
    write_fic_mfa_maintainer_script "$package_root" postrm

    rm -f "$output_deb"
    build_deb_package "$package_root" "$output_deb"

    printf '%s\n' "$output_deb"
}

build_fic_gui_package() {
    local package_name="fic-gui"
    local package_root
    local binary_depends
    local package_depends
    local output_deb
    local qt_plugin_dir

    package_root="$(init_package_root "$package_name")"
    output_deb="$DIST_DIR/${package_name}_${PACKAGE_VERSION}_${PACKAGE_DISTRO_TAG}_${ARCH}.deb"

    mkdir -p "$package_root/opt/fic/bin"
    install_cmake_component "$FIC_GUI_BUILD_DIR" fic-gui "$package_root"
    mv "$package_root/opt/fic/bin/fic-gui" "$package_root/opt/fic/bin/fic-gui.real"
    qt_plugin_dir="$(find_qt_plugin_dir)" || {
        echo "Failed to locate Qt plugin directory for fic-gui bundling" >&2
        exit 1
    }
    fic_gui_create_launcher "$package_root" || return 1
    chmod 0750 "$package_root/opt/fic/bin/fic-gui"
    chmod 0750 "$package_root/opt/fic/bin/fic-gui.real"
    fic_gui_create_qt_conf "$package_root" || return 1
    fic_gui_bundle_qt_runtime "$package_root" deb "$qt_plugin_dir" || return 1
    fic_gui_verify_runtime_compliance "$package_root" || return 1

    binary_depends="$(detect_gui_depends "$package_root")" || return 1
    package_depends="$(join_depends "$binary_depends" "fic (= ${PACKAGE_VERSION})" "fic-dick (= ${PACKAGE_VERSION})")"

    write_control_file \
        "$package_root" \
        "$package_name" \
        "$package_depends" \
        "Free Integrity Control GUI package" "" fic-gui-system-qt

    write_common_preinst "$package_root"
    write_symlink_postinst "$package_root" "fic-gui" "/opt/fic/bin/fic-gui"
    write_symlink_prerm "$package_root" "fic-gui" "/opt/fic/bin/fic-gui"

    rm -f "$output_deb"
    build_deb_package "$package_root" "$output_deb" || return 1
    cp "$package_root/usr/share/doc/fic-gui/third-party-components.json" \
        "$output_deb.third-party-components.json"

    printf '%s\n' "$output_deb"
}

build_fic_gui_system_qt_package() {
    local package_name=fic-gui-system-qt
    local package_root output_deb binary plugin_depends binary_depends
    package_root="$(init_package_root "$package_name")" || return 1
    output_deb="$DIST_DIR/${package_name}_${PACKAGE_VERSION}_${PACKAGE_DISTRO_TAG}_${ARCH}.deb"
    binary="$package_root/opt/fic/bin/fic-gui"
    fic_gui_stage_system_payload "$package_root" || return 1
    binary_depends="$(detect_binary_depends "$binary")" || return 1
    if ! grep -Eq '(^|, )libqt6widgets6(t64)?([[:space:]:,(]|$)' <<<"$binary_depends"; then
        echo 'System GUI dependency analysis did not resolve Qt6 Widgets' >&2
        return 1
    fi
    plugin_depends="$(fic_gui_system_plugin_dependencies deb)" || return 1
    write_control_file "$package_root" "$package_name" \
        "$(join_depends "$binary_depends" "$plugin_depends" "fic (= ${PACKAGE_VERSION})" "fic-dick (= ${PACKAGE_VERSION})")" \
        "Free Integrity Control GUI using system Qt6" "" fic-gui || return 1
    write_common_preinst "$package_root" || return 1
    write_symlink_postinst "$package_root" "$package_name" "/opt/fic/bin/fic-gui" || return 1
    write_symlink_prerm "$package_root" fic-gui "/opt/fic/bin/fic-gui" || return 1
    build_deb_package "$package_root" "$output_deb" || return 1
    printf '%s\n' "$output_deb"
}

detect_prelogin_depends() {
    local package_root="$1"
    detect_binary_depends "$package_root/opt/fic/bin/fic-prelogin" \
        "$package_root/opt/fic/bin/fic-prelogin-integration" \
        "$package_root/usr/libexec/fic/fic-prelogin-frontend"
}

detect_prelogin_plugin_depends() {
    local plugins plugin owner
    plugins="$(find_qt_plugin_dir)"
    for plugin in platforms/libqeglfs.so egldeviceintegrations/libqeglfs-kms-integration.so; do
        [ -f "$plugins/$plugin" ] || { echo "Missing system Qt EGLFS/KMS plugin: $plugin" >&2; return 1; }
        owner="$(fic_gui_package_owner deb "$plugins/$plugin")" || return 1
        printf '%s, ' "$owner"
    done
}

build_fic_prelogin_package() {
    local package_name=fic-prelogin
    local package_root output_deb binary_depends plugin_depends
    package_root="$(init_package_root "$package_name")"
    output_deb="$DIST_DIR/${package_name}_${PACKAGE_VERSION}_${PACKAGE_DISTRO_TAG}_${ARCH}.deb"
    install_cmake_component "$FIC_PRELOGIN_BUILD_DIR" fic-prelogin "$package_root"
    binary_depends="$(detect_prelogin_depends "$package_root")" || return 1
    plugin_depends="$(detect_prelogin_plugin_depends)" || return 1
    plugin_depends="${plugin_depends%, }"
    write_control_file "$package_root" "$package_name" \
        "$(join_depends "$binary_depends" "$plugin_depends" "fic (= ${PACKAGE_VERSION})" "systemd" "dbus" "passwd" "fonts-dejavu-core")" \
        "FIC optional local pre-login systemd gate"
    cat > "$package_root/DEBIAN/preinst" <<'EOF'
#!/bin/sh
set -eu
if ! getent passwd fic-prelogin >/dev/null; then
    useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin fic-prelogin
fi
EOF
    cat > "$package_root/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -eu
case "$1" in
    configure)
        if [ -d /run/systemd/system ]; then
            /opt/fic/bin/fic-prelogin-integration activate
        else
            echo 'FIC prelogin inactive: systemd is offline; activate explicitly after boot' >&2
        fi
        ;;
esac
EOF
    cat > "$package_root/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -eu
case "$1" in
    remove|deconfigure|upgrade) /opt/fic/bin/fic-prelogin-integration deactivate ;;
esac
EOF
    chmod 0755 "$package_root/DEBIAN/preinst" "$package_root/DEBIAN/postinst" "$package_root/DEBIAN/prerm"
    build_deb_package "$package_root" "$output_deb" || return 1
    printf '%s\n' "$output_deb"
}

main() {
    require_command cmake
    require_command dpkg-deb
    require_command dpkg-shlibdeps
    require_command groupadd
    require_command getent
    require_command ldd
    require_command objdump
    require_command python3
    require_command readelf
    require_command readlink

    mkdir -p "$DIST_DIR"

    build_project "$FIC_DICK_SRC_DIR" "$FIC_DICK_BUILD_DIR"
    build_project "$FIC_SRC_DIR" "$FIC_BUILD_DIR"
    build_project "$FIC_SESSION_AGENT_SRC_DIR" "$FIC_SESSION_AGENT_BUILD_DIR"
    build_project "$FIC_CLI_SRC_DIR" "$FIC_CLI_BUILD_DIR"
    build_project "$FIC_GUI_SRC_DIR" "$FIC_GUI_BUILD_DIR"
    build_project "$FIC_PRELOGIN_SRC_DIR" "$FIC_PRELOGIN_BUILD_DIR"

    verify_built_binary "$FIC_DICK_BUILD_DIR/fic-dick" fic-dick
    verify_built_binary "$FIC_BUILD_DIR/fic" fic
    verify_built_binary "$FIC_SESSION_AGENT_BUILD_DIR/fic-session-agent" fic-session-agent
    verify_built_binary "$FIC_CLI_BUILD_DIR/fic-cli" fic-cli
    verify_built_binary "$FIC_GUI_BUILD_DIR/fic-gui" fic-gui
    verify_built_binary "$FIC_PRELOGIN_BUILD_DIR/fic-prelogin" fic-prelogin

    local dick_deb
    local fic_deb
    local session_agent_deb
    local cli_deb
    local gui_deb system_gui_deb
    local prelogin_deb

    dick_deb="$(build_fic_dick_package)"
    fic_deb="$(build_fic_package)"
    session_agent_deb="$(build_fic_session_agent_package)"
    cli_deb="$(build_fic_cli_package)"
    gui_deb="$(build_fic_gui_package)" || exit 1
    system_gui_deb="$(build_fic_gui_system_qt_package)" || exit 1
    prelogin_deb="$(build_fic_prelogin_package)" || exit 1

    verify_deb_metadata "$dick_deb" fic-dick
    verify_deb_metadata "$fic_deb" fic
    verify_deb_metadata "$session_agent_deb" fic-session-agent
    verify_deb_metadata "$cli_deb" fic-cli
    verify_deb_metadata "$gui_deb" fic-gui
    verify_deb_metadata "$system_gui_deb" fic-gui-system-qt
    verify_deb_metadata "$prelogin_deb" fic-prelogin
    verify_deb_gui_compliance_metadata "$gui_deb"

    echo "Packages created:"
    echo "  $dick_deb"
    echo "  $fic_deb"
    echo "  $session_agent_deb"
    echo "  $cli_deb"
    echo "  $gui_deb"
    echo "  $system_gui_deb"
    echo "  $prelogin_deb"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
