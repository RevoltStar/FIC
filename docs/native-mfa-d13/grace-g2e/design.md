# G2-E.2: design and source contracts

Base: 0a60bf52a97d119e7d9d05a934c62bbe68dafe67. Authentication architecture G1–G2-D accepted.

## Upgrade options evaluated before implementation

| Option | Scope / ownership / failure behavior | Decision |
|---|---|---|
| Release/reapply in upgrade | Changes package scripts and both backend lifecycle; ends activation and may remove mandatory OTP during maintenance; existing package contract explicitly forbids upgrade ownership rollback | Rejected |
| Immutable templates + policy-owned active resources | Remove four payload files, move active files to DATA_DIR, existing witness/CAS create/remove; no scriptlet rollback or new owner; partial state retains witness and fails proof | Selected |
| Conffiles / RPM config(noreplace) | Retains package and policy dual writers; may prompt or leave old/new variants; package manager does not validate System witness or approved graph | Rejected |
| Restore overwritten resources after unpack | Requires new coordinated recovery step after topology was already destroyed; authenticated operations can encounter partial graph | Rejected |

Immutable templates are the existing compiled renderer constants. Legacy OTP-only
conversation remains an immutable package file under SHARE_DIR/unlock-pam.
Active KDE/XFCE FULL and PASSWORD files live in DATA_DIR/unlock-pam{,-password}.
Packages deliver only trusted empty parent directories, never their active contents.
Existing System owner publishes outer recovery witness before exclusive creation.
Release durably removes only the admitted generated bodies before removing/restoring
outer witness. Missing files under a retained witness are allowed for release retry,
not silently repaired by normal reapply. Foreign/unowned files remain conflicts.
No experimental layout migration or compatibility read is introduced.

## Read-only inventory

A bounded method in existing PamConfiguration shares the existing rule parser and
SecureStateFile reader across package-hooks, incident detach, SSH release and final
unrecorded inspection. Mutation/attach path resolution is unchanged.

Only common-{auth,account,password,session,session-noninteractive}.pam-old are
recognized updater backup candidates when the corresponding base service exists. All metadata/bytes are read and validated;
these files are not default roots. Includes/substacks or a normal alias to one of
them make it active. Other *.pam-old names remain roots. This is a bounded stock
updater convention, not a claim that arbitrary pam_start(backup-name) is impossible.
No census of every possible OS PAM client is introduced. Backups are never removed.
Missing/untrusted include targets, unsafe aliases, cycles and budget exhaustion
cannot prove absence. Existing package ancestor-root checks remain in place.

Relative one-leaf aliases remain read-only. Only the gdm-smartcard alternative
chain under the sibling alternatives directory is accepted, with fixed package
leaf names, owner/mode/link checks and alias identity rechecks. It permits reading,
not writing through a symlink or relaxing ownership/CAS. No stock alias is rewritten.

## Sources checked

* [Linux-PAM pam.d(5)](https://manpages.debian.org/trixie/libpam-runtime/pam.d.5.en.html): service selection, include/substack, local/vendor precedence.
* [pam-auth-update(8)](https://manpages.debian.org/trixie/libpam-runtime/pam-auth-update.8.en.html): backup naming and local modifications.
* [update-alternatives(1)](https://manpages.debian.org/trixie/dpkg/update-alternatives.1.en.html): generic link → alternatives link → selected file.
* [Debian Policy files](https://www.debian.org/doc/debian-policy/ch-files.html) and [maintainer scripts](https://www.debian.org/doc/debian-policy/ch-maintainerscripts.html): conffile ownership and old/new script ordering.
* [RPM spec](https://rpm.org/docs/4.20.x/manual/spec.html): payload/config file management and scriptlet dependencies.

History: package-hook physical enumeration dates to 752354c8, before Grace B;
SSH inventory/release work to 6857c32f and subsequent MFA integration. The active
private payload overlap was introduced by 8c607ec7 privileged unlock transactions.
Current VM verified independently: debian13m2, Debian13.4, REMOVED, GDM active,
stock absolute gdm-smartcard chain intact. Old/new Debian13 isolated binary reproductions now confirm both inventory defects
and their fixes, including an actually included backup and a reference through the
stock alternative. Final real-package active upgrade and off-MFA upgrade PASS. Final active remove/purge
passed through the actual daemon and ordinary package scripts; see audit.md for
the separate failed first cycle and accepted clean cycle2.
