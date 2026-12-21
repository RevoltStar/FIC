# FIC Debian and Ubuntu packaging

Payload бинарников, service-файлов, конфигурации и данных берется из
именованных CMake install-компонентов. Скрипты упаковки отвечают за metadata,
maintainer scripts и Qt runtime bundle, но не поддерживают отдельную копию
production-путей в исходных systemd/tmpfiles/udev-файлах.

Системные ELF-зависимости вычисляются через `dpkg-shlibdeps` во временном
Debian source-package контексте. Ошибка анализа или пустой результат прерывают
сборку пакета; подстановка сокращённого списка зависимостей не допускается.
Runtime-проверки установки должны включать образ без заранее установленных
build/devel-зависимостей, чтобы они не скрывали ошибки `Depends`.

Профиль Debian 13 выбирает MFA v2 для daemon, CLI и обоих GUI. Компонент
`fic` устанавливает `pam_fic_factor.so`, `pam_fic_ssh_stage_v2.so` и
`pam_fic_unlock_v2.so` в multiarch PAM-каталог с режимом 0644, а
`/usr/libexec/fic/fic-unlock-mfa-v2` — с режимом 4755. Все четыре файла
принадлежат `root:root`. Анализ `dpkg-shlibdeps` включает PAM-модули и
привилегированный helper. Минимальная версия `libfido2-1` — 1.15.0.
`fic-cli` использует libqrencode. В bundled GUI QtConcurrent поставляется
из той же версии исходного пакета `qt6-base`, что и остальной Qt runtime.
В system Qt GUI `dpkg-shlibdeps` формирует зависимость `libqt6concurrent6`.
Состав остальных платформ сохраняется.

Проверки реальных DEB и команды запуска чистой VM описаны в
[нативном package smoke](../../tests/integration/mfa-v2/packages/README.md).

`sudo`, `procps` и `openssh-server` не являются обязательными зависимостями FIC.
Uninstall не устанавливает управляемые программы: при отсутствии ownership
backend доказывает отсутствие физических FIC-артефактов и незавершённых операций.
Неподтверждённое состояние и активный ownership сохраняют строгий отказ.
SYSCTL runtime использует `/proc/sys` напрямую, а загрузчик профилей —
systemd-sysctl; утилиты procps для работы ядра FIC не нужны. Ограничения release
описаны в [package lifecycle](../../docs/package-lifecycle.md).

This packaging flow builds seven distribution-specific Debian-format packages:

- `fic-dick`
- `fic`
- `fic-session-agent`
- `fic-cli`
- `fic-gui` (bundled Qt)
- `fic-gui-system-qt` (system Qt6)
- `fic-prelogin`

## Package contents

`fic-dick` installs:

- `/opt/fic/bin/fic-dick`
- `/lib/systemd/system/fic-device.service`
- `/lib/systemd/system/fic_get_device_info.service`
- `/etc/udev/rules.d/99-fic-devices.rules` (bootstrap, затем active generated policy)

`fic` installs:

- `/opt/fic/bin/fic`
- `/opt/fic/bin/fic-udevadm-trigger`
- immutable defaults under `/opt/fic/share/default-config/*.conf`
- working `/opt/fic/config` is created by the first-install maintenance command,
  not carried in the package payload
- `/opt/fic/db`
- `/opt/fic/image`
- `/opt/fic/lang`
- `/opt/fic/log`
- `/opt/fic/notify`
- `/lib/systemd/system/*` from `fic/src/resources/service`
- inactive package profiles `/usr/share/pam-configs/fic-faillock-notify`,
  `/usr/share/pam-configs/fic-faillock-authfail`,
  `/usr/share/pam-configs/fic-faillock-preauth-required`,
  `/usr/share/pam-configs/fic-faillock-authsucc`,
  `/usr/share/pam-configs/fic-pwquality` and
  `/usr/share/pam-configs/fic-pwhistory`
- `/bin/fic` symlink to `/opt/fic/bin/fic`

During installation, `fic.service`, `fic-device.service` and `fic-notify.service`
are enabled and started automatically. `fic-device.service` performs initial
device reconciliation itself from current udev/sysfs inventory. The
`fic_get_device_udev_info.service` helper no longer runs a mass
`udevadm trigger`; it waits for the device daemon and then runs the
permanent-device check.

`fic-session-agent` installs:

- `/usr/libexec/fic/fic-session-agent` (`root:root`, mode `0755`)
- `/etc/xdg/autostart/fic-session-agent.desktop`

`fic-cli` installs:

- `/opt/fic/bin/fic-cli`
- `/bin/fic-cli` symlink to `/opt/fic/bin/fic-cli`
- `/usr/share/bash-completion/completions/fic-cli`

`fic-gui` installs:

- `/opt/fic/bin/fic-gui`
- `/opt/fic/bin/fic-gui.real`
- bundled Qt runtime under `/opt/fic/qt`
- `/bin/fic-gui` symlink to `/opt/fic/bin/fic-gui`

Each project is packaged as a single binary file placed into `/opt/fic/bin`.

## Dependency chain

- `fic` depends on `fic-dick`
- `fic` directly depends on `libpam-runtime`, `libpam-modules` and
  `libpam-pwquality`: the first provides `pam-auth-update`, the second owns the
  core PAM modules referenced by the FIC profiles, and the third provides
  `pam_pwquality.so`; FIC ships its own inactive `fic-pwquality` activation
  profile and never takes ownership of the distro `pwquality` profile.
  AuthenticationLockout additionally installs four permanent pam-auth-update
  hook profiles plus four `/etc/pam.d/fic-faillock-*` conffile slots. The
  hooks are infrastructure; only journal-bound slot markers are policy-owned.
- `fic` directly depends on `libnotify-bin` for `notify-send` and on
  `util-linux` for the notification dispatcher's `setpriv`
- `fic` recommends `fic-session-agent`
- `fic-gui` depends on both `fic` and `fic-dick`

As a result:

- `fic` cannot be installed without `fic-dick`
- `fic` can be installed without `fic-session-agent`, but desktop-session policies
  require the agent package to be installed and running in graphical sessions
- `fic-gui` cannot be installed without `fic` and `fic-dick`

## Ownership and permissions

During installation each package:

- creates the system group `fic` if it does not already exist;
- owns immutable `/opt/fic/share/default-config/*.conf` as ordinary package files;
- bootstraps the working config tree only on first install when its directory
  is absent; upgrades preserve existing files and reject missing `GLOBAL.conf`;
- initializes a missing `/opt/fic/db/devices.db` directly at the current schema
  through the offline maintenance command;
- creates `/opt/fic/lockstatus` and `/opt/fic/db/commandhash.txt` only when they do not yet exist;
- never recursively repairs ownership/modes in the shared persistent tree;
- installs the private clients `fic-cli`, `fic-gui` and `fic-gui.real` as
  `root:fic 0750`; `/opt/fic` and `/opt/fic/bin` are `root:fic 2750`.

DEB archives retain numeric `root:root` ownership (`--root-owner-group`). Each
client package's configure postinst independently establishes its own files'
`root:fic 0750` and the two private parent directories, including on reinstall
and upgrade. It validates physical root-owned, non-writable parents and
single-link regular non-writable root-owned payloads before changing metadata;
symlinks, wrong types/owners and unsafe links fail closed. It never repairs
config/DB/log/journal/incident files.

Native permissions/GUI evidence and its scope:
[private client permissions validation](../../docs/private-client-permissions-validation.md).

Members of `fic` mutate configuration and device state through the two
administrative sockets. Direct access to configuration, database and binary
files is read-only.

## Installation lifecycle

Package versions are embedded through `FIC_PRODUCT_VERSION`. The existing
`fic-dick` dependency carries the infrastructure-only helper. Compatible install
and upgrade establish INSTALLING before payload replacement, prove configuration,
MutationJournal, PAM/incident infrastructure and the current device DB schema,
then explicitly publish INSTALLED before starting and health-checking services.
Failed proofs leave startup fenced; upgrade never performs ownership rollback or
restores old executables. See [package lifecycle](../../docs/package-lifecycle.md)
for the authoritative state, override, remove/purge and failure contract.

Existing working configs and a non-empty database are never overwritten or
converted. Incompatible state makes installation fail with an explicit error.
The canonical config authority is a real `root:fic` directory with mode `2750`
and single-link regular `root:fic` files with mode `0640`. Unsafe existing
metadata is neither repaired nor accepted by package configuration or daemon
startup. The first-install-only `ensure-config-first-install` command proves
the metadata of the tree it creates; upgrades use `ensure-config`.
Normal removal deletes package-owned defaults naturally, but never explicitly
deletes FIC-owned working configs, the working database or logs. No
`DEBIAN/conffiles` entry is created for `/opt/fic/config/*.conf`.
The complete state contract is in
[`docs/upgrade-contract.md`](../../docs/upgrade-contract.md).

The `fic` package runs `fic --trust-sync-platform` before enabling services and
generates exact `dpkg` `interest-noawait` file triggers from the compiled
platform profile's executable candidates. On a triggered maintainer-script
run, the activated paths are passed to `fic --trust-sync-platform-affected`.
FIC ignores unrelated paths and verifies only the affected logical executables
against package checksums before atomically refreshing their SHA-256 references.
A failed package integrity check leaves all existing references unchanged and
fails the maintainer-script action.

## PAM integration

The Debian and Ubuntu `fic` package ships ten declarations under
`/usr/share/pam-configs/`: four legacy faillock profiles, `fic-pwquality`,
`fic-pwhistory`, and four permanent `fic-faillock-hook-*` integration
profiles. The declarations are ordinary package data, not conffiles. The
package also owns four `/etc/pam.d/fic-faillock-*` conffile slots.

`pam-auth-update` remains the owner of generated `common-*`. On configure the
maintainer script first runs the read-only pre-attach validation

```sh
/opt/fic/bin/fic --maintenance validate-pam-slots-before-attach
```

and aborts package configuration (before the daemon is started) when the
preserved `/etc/pam.d/fic-faillock-*` slots are not proven canonical-neutral
or journal-bound FIC-owned state. Only after a passing validation does it run
`pam-auth-update --package` and explicitly enable the four permanent hook
profiles. It never uses `--force`. Runtime policy enable/disable does not own
those hook selections: AuthenticationLockout owns only strict marker blocks
inside the four slot files.

On remove, the running daemon first enters durable UNINSTALLING and releases
ownership through `policy rollback all` without changing configured ENABLE/values.
The infrastructure helper then takes daemon.lock, proves stopped unit/cgroup and
process state, detaches permanent hooks and independently proves the absence of
PAM references. Overrides cannot waive those final proofs. There is no autonomous
rollback or automatic reattachment/restart on `abort-remove`; failed release
retains its provenance and UNINSTALLING until a successful retry.

Remove preserves working configuration and the journal/witness pair. A late
purge without the daemon ELF uses the previous REMOVED proof under daemon.lock
and deletes that retained data. dpkg may delete its own neutral PAM conffiles
before postrm; failed postrm does not authorize deletion of FIC data. Retry is
idempotent. The restrictive REMOVED marker remains after purge.

The hook topology is:

```text
fic-faillock-hook-preauth  -> /etc/pam.d/fic-faillock-preauth
fic-faillock-hook-authfail -> /etc/pam.d/fic-faillock-authfail
fic-faillock-hook-authsucc -> /etc/pam.d/fic-faillock-authsucc
fic-faillock-hook-account  -> /etc/pam.d/fic-faillock-account
```

An active slot carries the exact journal mutation id and strategy. A neutral
slot contains one `optional pam_deny.so`: this preserves the one-element slot
shape used when `pam-auth-update` calculates numeric jumps, while a degenerate
stack containing only the hook fails closed. A strategy transition rewrites
only the FIC-owned slots; `common-*` is never directly edited by the daemon.

Legacy selector declarations in package data are not permission to adopt old
ownership or to migrate arbitrary development installations. Compatible upgrade
validates current provenance; no guarantee is made that a new script can prevent
an old package manager scriptlet from running. Password quality/history use the
current C2 owned-slot and joint package preflight/release contract. Pre-attach
validation must accept its active-owned/neutral-sibling shape, and must not use
the obsolete legacy pair validator.

The ownership/diagnostic details are in
[`docs/pam-owned-faillock-slots.md`](../../docs/pam-owned-faillock-slots.md).

## System Qt GUI option

Install `fic-gui-system-qt` to use the distribution Qt6 runtime. Both GUI
packages install the `fic-gui` command, require matching versions of `fic` and
`fic-dick`, and restrict the executable to root and the `fic` group.
The two variants conflict. Hand both the desired local archive and the
removal request for the other variant to APT if interactive conflict
resolution is unavailable. For example, from a directory containing the
packages, use `apt-get install ./<system-gui-archive> fic-gui-`, or the reverse
with the bundled archive and `fic-gui-system-qt-`.
The system package contains the GUI ELF and relies on the target package
manager for the Qt libraries and the XCB and JPEG plugin packages.

Run the GUI transaction test in a fresh disposable target container with
Xvfb, xauth, and the FIC installation prerequisites. Mount the repository
and one platform's package directory read-only, then run:

```sh
FIC_DISPOSABLE_GUI_VARIANT_TEST=1 bash /workspace/tests/integration/packaging/gui-variant-install-test.sh deb /packages
```

Use a second clean container with `FIC_GUI_TEST_SCENARIO=remove` to exercise
fresh system GUI installation and removal. The smoke test checks the loaded
Qt libraries and plugins as a member of the `fic` group.
