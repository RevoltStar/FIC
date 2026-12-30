# Package lifecycle

This contract replaces the unfinished M1 runtime/finalizer design. Real FIC
DEB/RPM acceptance and its limits are recorded in
[package-lifecycle-validation.md](package-lifecycle-validation.md).

## State and admission

`/var/lib/fic-lifecycle/status` is a root:root, mode0600 single-link regular
file in a root:root mode0700 physical directory. Accepted contents are exactly
`INSTALLING`, `INSTALLED`, `UNINSTALLING`, or `REMOVED`, followed by one newline.
Missing, malformed, aliased or untrusted state never authorizes daemon startup.
Installation must explicitly establish startup permission after infrastructure
proofs. It is not a proof that the package manager has already exited.

The daemon holds the existing daemon.lock for its lifetime, independently of
its IPC socket. In UNINSTALLING it starts in restricted mode, including with
broken policy configuration: no startup apply, incident containment/reconcile,
periodic apply or session reconciliation. Read-only IPC does not enter the
ordinary incident preflight/post-reconciliation path.

The daemon builds the same production policy set and validates the same
metadata and dependency graph for both registry purposes. Operational
admission requires every policy instance to have successfully loaded its
module file before graph validation and publication. A failed initial build
prevents ordinary startup. A failed rebuild retains the previous registry
and stops dependent apply and reconciliation for that operation.

In UNINSTALLING the UninstallRollback registry retains owners even if their
configuration could not be read. A running daemon restricts its Operational registry at
publication of UNINSTALLING, before writer drain, without reloading policies.
Rebuilds preserve that restriction. Ordinary policy execution is forbidden.

Module descriptors need only validated metadata. Restricted policy lists,
status and value queries require a successful initial read for each selected
policy and proof that its cached entries still match the current file.
Failure rejects the entire request with `ok=false`. This check grants no
rollback authority. Journal, ownership, dependency, CAS and physical release
proofs still apply, including each backend's own configuration requirements.

`fic-cli prepare-uninstall` requires a root IPC peer. Requests are executed
synchronously by the daemon event loop. Before reporting success it acquires
the existing command-hash mutation lock, publishes UNINSTALLING durably, stops
auxiliary writer units, proves their stopped unit/cgroup state, and performs
a bounded process census. A failed drain leaves UNINSTALLING active; retry is
allowed. Trust-sync rechecks Installed while holding the same hash-store lock.
New device writers refuse admission outside Installed. Database initialization
is restricted to Installing. No uninstall cancellation exists.

Mutating IPC in this mode returns `error_code=UNINSTALL_IN_PROGRESS`, logs and
security-audits the refusal without sending a notification per request. Unknown
commands are denied by default. Rollback all and prepare require root.

The census does not fence arbitrary privileged execution. The contract covers
cooperating current binaries and detected manual copies; it does not claim
kernel-level exclusion of an independently launched old or modified binary.

## Release and package integration

The running daemon is the only ownership release engine. Package scripts use
an infrastructure-only helper, shipped with the existing fic-dick dependency,
after daemon prepare/rollback. The helper takes daemon.lock, repeats actual
systemd unit/cgroup/process proofs, detaches permanent hooks and proves no PAM
references remain before recording Removed. It never loads a policy journal.
Cross-distribution package-manager results are in the validation report.
Existing SSH, ownership/CAS, non-reverting policy and
MutationJournal contracts remain.

## Registered rollback classes

Bulk rollback enumerates the production registry, then verifies every active
journal owner is known. A registered policy is considered even when its saved
status is DISABLE. Unknown active owners fail the global preflight; no resource
independence is invented for them. Existing Prepared/RollbackFailed semantics
and schema are unchanged.

| Registered class | Uninstall treatment |
| --- | --- |
| SYSCTL | Existing scalar/file rollback and resource hints |
| DAC/SudoEdit | Existing shared sudo rollback, uninstall target excludes every policy; no config DISABLE writes |
| NET/SshEdit | Existing journal reverse delta and platform release restrictions; active ALT/Ubuntu SSH must first be stopped by the administrator |
| FIREWALL/HostFiltering managed policies | Existing nft ownership rollback; with no journal entry, strictly prove absence of the reserved object and validate ownership document |
| FIREWALL exclusive control | Unsupported; never invent an undo; unexpected active ownership blocks removal |
| FIREWALL incident exceptions | NotEnrolled; incident/package hooks handled separately |
| OSS/Grub | Existing three enrolled variable rollback contracts |
| IDENTITY_ACCESS/SSSD | Existing managed snippet rollback; physically absent trusted parents/snippet without a record prove nothing to release, staging artifacts remain a conflict |
| IDENTITY_ACCESS/KERBEROS | Existing scalar rollback |
| IDENTITY_ACCESS/PAM and internal PAM_CONTAINER | Joint platform topology/provider/password release before per-policy resolution; independent physical final proof |
| IDENTITY_ACCESS/USER_CREATION | Existing journal-backed defaults rollback, including the Alterator assignment on ALT p11 |
| IDENTITY_ACCESS/NSS ALT role groups | Restore `/etc/role` and the journal-proven file/link pairs in `/etc/role.d` |
| IDENTITY_ACCESS/PASSWORD_AGING | Five scalar login.defs policies release; two account operations intentionally non-reverting |
| OSS/DesktopEnvironment | Joint domain release plus physical proof before retiring scope checkpoint; non-reverting policy identities retain their contract |
| OSS/DisplayManager | Joint domain release and physical proof before retiring checkpoint; no DM restart |
| DAC/Mode_and_Owner; OSS/Fstab (11); Device Control; other explicit NotEnrolled controls | No historical OS state restoration; unexpected active non-scope ownership is an error |

A complete reverse Required-dependency plan is checked before release. Shared
PAM/DE/DM owners form resource groups. A failed dependent blocks its prerequisite,
while unrelated groups continue. Reports include per-policy status, mutation IDs,
resource outcomes, retained active records and native provider/password details.

SSH, SUDO and SYSCTL are optional managed resources, not installation
prerequisites. With no active records anywhere in the corresponding backend,
rollback inspects its physical ownership namespace, trusted ancestors, file
identity/metadata and interrupted atomic staging. SUDO additionally inspects
the include graph, detached sudoers.d fragments and historical proof paths;
SSH also inspects historical resource paths. Only proven absence of owned
state yields `NOTHING_TO_RELEASE` in rollback-all. An empty journal alone is
insufficient. Unreadable, untrusted or orphan artifacts fail closed without
adoption or journal changes. A no-op does not require visudo, sshd_config or
foreign sysctl loader configuration to exist. Active ownership always uses
the existing strict release/CAS path, even if the managed program was removed.
Bulk uninstall additionally performs a final read-only SSH/SUDO/SYSCTL physical
proof after attempting recorded releases. Per-owner success is provisional:
a remaining orphan, including unknown markers/keys, detached fragments,
historical paths or staging, makes the overall result fail. The report names
the domain and `phase=FINAL_PHYSICAL_PROOF`; summary includes
`final_physical_failed`. If active ownership remains, its original rollback
error/ACTIVE_RECORD_REMAINS is retained instead of inventing a no-op.

For SYSCTL, absence of assignments is not proof of artifact absence. Uninstall
rejects even an empty or header-only managed file without active ownership;
it neither deletes nor adopts it. The existing last-owner rollback deletes
the file. SUDO's last global owner likewise deletes its inert container after
durable include release; incomplete intermediate containers are not acceptable
released state. Ordinary apply and policy disable semantics remain unchanged.
Explicit administrator repair of an orphan permits an idempotent retry once
all other physical and provenance checks pass.

No program is installed automatically to make rollback succeed. SYSCTL uses
direct `/proc/sys` access and systemd-sysctl, not the optional procps utility.
A failure does not disable any configured policy or discard its provenance.

Administrative IPC uses the existing API version and framing. The new root-only
requests are `{"command":"prepare_uninstall","api_version":1}` and
`{"command":"rollback_all","api_version":1}`. `status` includes
`lifecycle_state`; a successful prepare returns UNINSTALLING. Bulk rollback
returns `ok`, `message`, `results` and `summary`. Global unprovable provenance
uses `error_code=ROLLBACK_STATE_UNPROVEN`; individual failures retain a detailed
report and are distinct from that global refusal. Existing GUI/CLI mutations
receive the daemon's explicit uninstall error instead of an implicit save/apply.

Password-domain applicability is explicit: Debian/Ubuntu require both resolved
password capabilities with pam-auth-update topology. A missing capability,
unavailable/empty service scope or unexpected topology fails the PAM group and
is retained as a `PAM_PASSWORD` / `FAILED` JSON result. Only the resolved native
ALT p11 passwdqc/static + pwhistory/TCB pair makes the C2 domain
`NOT_APPLICABLE`; its native release backends still run.

### Debian 13 MFA v2 payload

The Debian 13 profile selects MFA v2 for the daemon, PAM payload and clients.
On first install, `fic.service` provisions MFA v2 after the existing lifecycle
reaches INSTALLED. The default policy is DISABLE. The daemon restores runtime
resources on startup and retains the persistent profile and registrations.

In-place upgrade from a package without the v2 factor module is unsupported.
Release MFA and remove the old package through its normal lifecycle before
installing the v2 package. The incoming preinst refuses replacement, although
dpkg may already have invoked the outgoing package's prerm. For a v2-to-v2
upgrade, release the v2 System and SSH MFA owners before installing the update.
The infrastructure helper rechecks their journal state under daemon.lock
after stopping writers. Active MFA v2 also continues to block normal removal.
APT may remove reverse dependencies before the main package refuses removal.
The main daemon and MFA payload remain installed. A client removed by APT can
be installed separately at the matching version.

REMOVE retains the v2 registration objects and receipts. Late PURGE checks
the existing Removed proof and FICR1 ownership receipts, including their
checksums and inode/content witnesses. It deletes proven v2 records and
completes interrupted receipt cleanup. Unproven objects are left in place.
A fresh install refuses to adopt a nonempty registration store.

Startup can finish initial provisioning when the final desired-state file is
absent, both registration stores are absent or empty and the journal has
no MFA owner. It keeps a valid previously published initial relying party
and profile. Normal startup continues to treat existing registrations and
ownership as persistent state. After publishing Installed, Debian 13 postinst
clears the FIC unit start limits before the normal start. A restart under an
incomplete installation can otherwise exhaust the start limit.
Package validation is recorded in
[stage 11.6](mfa-v2/production-stage11.md#116--жизненный-цикл-debian-пакетов).

### Historical Debian 13 unified MFA v1

The D13 package ships the SSH stage selector and disabled system MFA profiles.
The sole user-state key is `IDENTITY_ACCESS/PAM/mfa_required`; the policy is still
unregistered pending full G3 native acceptance and alternative-route readiness;
G2-E package/configuration acceptance is recorded in
[native audit](native-mfa-d13/grace-g2e/audit.md). There is
no separate NET MFA policy, legacy-state migration or dual-read. Ordinary SSH
configuration remains in NET.conf. Optional OpenSSH/Google/SSSD prerequisites
remain mandatory for the applicable admitted backend path.

The two current backend journal owners remain distinct. The SSH historical
owner ID is technical only. Uninstall creates fixed SSH MFA and System MFA
release nodes even when neither has a public registry entry. All graph edges
and unknown ownership are checked before mutation. Read-only MFA ownership and
release preflight runs before physical release.

The daemon releases SSH MFA first using current verified inputs, drained SSH
sessions/authentication children, safe conditional PAM detach and the existing
typed uninstall commit. System MFA follows, using its journal activation domain
and RollbackExecutor finalization. Shared PAM providers and needed SSSD inputs
wait for both; ordinary SSH blocks survive the MFA release and Port is last
among ordinary SSH owners. A failed MFA node blocks dependent providers.

UNINSTALLING, daemon.lock and writer proofs remain required. This is not the
administrative disable path: uninstall never flips policy values. No-owner
physical inspection still rejects orphan blocks/files/references. Emergency
infrastructure detach retains its no-PAM-references proof. Remove preserves
configuration/journal/witness; administrator TOTP registrations are preserved.
No automatic conversion of old configurations is supported. Since the unified
policy is deliberately unregistered, this stage does not promise public startup
activation of a saved ENABLE; internal/native entrypoints exercise the complete
coordinator until the remaining registration gates are closed.

### Debian 13 MFA resource ownership (G2-E.2)

The immutable renderer templates are compiled into FIC. Packages install trusted
empty `DATA_DIR/unlock-pam` and `DATA_DIR/unlock-pam-password` directories; the
four active KDE/XFCE envelopes are created exclusively by the existing System
MFA transaction, under its outer recovery witness and CAS. They are never package
payload. The legacy OTP-only service remains immutable under
`SHARE_DIR/unlock-pam/fic-unlock-totp`. Compatible new-to-new upgrade therefore
preserves active envelopes without ownership release or post-unpack repair.
Release durably removes admitted generated private files before releasing the
outer witness. Missing private files permit release retry, not ordinary repair.
Unowned files or modified bodies remain conflicts; no old experimental-layout
migration is supported. CMake component staging is authoritative for DEB; ALT RPM
has no Debian13 unlock resources. Package scriptlets are unchanged.
Canonical PAM profile priorities are serialized independently of the daemon
locale; human-readable number grouping cannot change admitted package bytes.

Package detach, incident verification, SSH release and final orphan inspection
share a bounded read-only PAM reference inventory. The five standard
`common-*.pam-old` updater backups are not roots while their base services exist;
includes/substacks and aliases make referenced backups active. Other names remain
roots. Unsafe/unreadable backups, unresolved includes and unknown aliases cannot
prove absence. The stock `gdm-smartcard` alternatives chain is read-only and
pinned, with a fixed set of targets. The SSH closed snapshot also admits only
that canonical chain, flattening its bytes solely into the private snapshot.
Live alias mutation/CAS admission is unchanged. No backups or aliases are edited
for package removal. Design and current acceptance:
[grace-g2e/design.md](native-mfa-d13/grace-g2e/design.md).

### Debian 13 upgrade with a locally managed common-auth

D13-1 introduces the permanent `fic-empty-password-hook`. If local edits
prevent pam-auth-update from attaching it, dpkg leaves FIC half-configured
and the lifecycle stays INSTALLING. The daemon stays stopped. The disabled
policy does not make the package attachment proof optional. The diagnostic
identifies the missing selection or physical PAM link.

Preserve the edited PAM file before repair. In the native recovery test, the
administrator restored the verified generated `common-auth` that immediately
preceded the local edit, then ran `dpkg --configure -a`. On a real system,
reconcile local requirements against the host's selected PAM profiles before
retrying, using an administrative connection independent of the affected PAM
stack. The package never forces regeneration or infers selection from an
unproven physical link. [pam-auth-update(8)](https://manpages.debian.org/trixie/libpam-runtime/pam-auth-update.8.en.html)

### Manual retry after infrastructure detach failure

A failed prerm may already have released policy ownership, stopped the daemon
and partially detached PAM. It retains `UNINSTALLING`, main payload, journal and
desired policy configuration. APT may already have removed dependent clients.
There is no automatic restart or return to `INSTALLED`. Successful updater exit
does not replace physical PAM-reference proof; referenced libraries remain.

After diagnosing and repairing the filesystem/infrastructure obstruction as
administrator, with the main FIC payload and trustworthy journal/witness still
present, retry using the restrictive state already established:

```sh
test "$(sudo cat /var/lib/fic-lifecycle/status)" = UNINSTALLING
# Repair the actual diagnosed obstruction; never edit status to INSTALLED,
# recreate released policy resources or clear ownership records.
sudo systemctl start fic.service
sudo apt-get remove fic
# Optional subsequent purge, after successful remove:
sudo apt-get purge fic fic-dick
```

Startup reads the durable fence and remains restricted: no startup/periodic
apply or incident reconciliation. The real prerm repeats prepare/rollback via
daemon IPC, proves stopped writers again and retries physical detach. This does
not require a remaining fic-cli executable. If journal/PAM evidence cannot be
proved, removal still fails closed and requires repair of the specific fault.
In the tested partial-detach case no manual PAM reattachment was necessary.


## Uninstall override and data retention

`/etc/fic-uninstall-overload` is trusted bounded data, never sourced shell. Root
ownership, physical trusted parent, regular single-link file and no writable
metadata are required. Missing file uses these defaults:

```text
ROLLBACK_TYPE=STANDARD
FIC_REQUIRED_UNINSTALL_STATUS=TRUE
FIC_REQUIRED_STOP=TRUE
```

`ROLLBACK_TYPE` also accepts `IGNORE_ERROR` (attempt rollback; tolerate individual
reported release failures) or `SKIP` (do not request or inspect policy rollback).
A globally unavailable journal/registry/rollback response still requires explicit
SKIP. Prepare/stop each accept FALSE (attempt and warn) or SKIP (do not request).
Malformed, duplicate, unknown, oversized or unsafe input is an error. Emergency
warnings go to stderr and the available system log. Actual absence of writers and
PAM references is mandatory in every mode. Overrides cannot turn foreign policy
artifacts into FIC-owned state, erase active references or adopt an orphan.

DEB remove retains desired configuration and journal/witness together. Late purge
uses the successful Removed proof under the same daemon.lock, without invoking a
removed ELF; it deletes configuration/database/journal/witness even after emergency
removal. The small restrictive Removed marker survives. A trusted fresh install
can replace it with Installing and later Installed after full proofs. RPM erase
retains persistent state; RPM has no native dpkg-style purge action.

Fresh install and compatible new-to-new upgrade perform configuration, journal,
PAM/incident and device DB proofs, explicitly publish Installed, then start normal
services after releasing daemon.lock. Upgrade performs no ownership rollback.
Main/device startup is parallel: main Wants device, device Requires main, with
no cross-unit After edge. The main daemon waits for compatible responding device
IPC only after early IR protection. A 60-second readiness failure is a nonfatal,
explicit failed startup-policy outcome: independent protection and administrative
IPC remain available; package READY still does not claim policy success.
UNINSTALLING bypasses this wait and apply, even if the device dependency refuses
writer admission. Explicit writer stop/census proofs remain mandatory. See
[the startup contract](startup-readiness.md).

Abort hooks never cancel Uninstalling or unconditionally restart/apply. Individual
policy apply errors may be reported by the running daemon without claiming that
persistent/infrastructure validation failed. Broken persistent state is fatal.

## Replacement of unfinished M1

| Old component | Current disposition |
| --- | --- |
| daemon.lock, durable atomic writes, writer census, domain CAS/release | Retained; used by daemon and closed infrastructure operations |
| lifecycle admission and phase model | Replaced by four-state explicit admission |
| runtime ABI/package prerequisite, runtime retention, manifest engine | Removed |
| package-session/coordinator and offline policy release commands | Removed; only running-daemon ownership release remains |
| deferred finalizer, transaction locks, retry/recovery protocol | Removed; explicit install completion replaces delivery/retry |
| legacy compatibility scripts/migration | Not supported; no false early-scriptlet refusal guarantee |

Historical research documents are marked superseded. They are not an additional
production lifecycle or evidence that the current native matrix passed.

## Локальные регистрации TOTP на Debian 13

DISABLE и remove сохраняют записи в `/etc/security/fic-mfa` и свидетельства
в `/etc/security/fic-mfa-confirmed`. При подтверждении кода daemon перед
публикацией записи сохраняет идентификатор устройства, inode и SHA-256
подготовленного файла. До замены допустимо свидетельство прежней версии.
Каталоги принадлежат root (0700), файлы создаются root (0600).
Purge проверяет соответствие свидетельству. Совпадения имени или синтаксиса
недостаточно. Чужие и подменённые записи не подлежат автоматическому удалению.
Удаление учётной записи ОС не отзывает TOTP. До повторного использования
имени выполните [явный отзыв](mfa-administration.md).
