# HANDOFF

## Current base / task

* main. G3-A/B/C Grace B на Debian 13 завершены в согласованном объёме.
  Production snapshot `c8ba197274a0c3fe56abc0bae840f922d491fa9c` неизменен.
  Локальные G3 commits содержат тестовую обвязку, evidence и документацию.

## Accepted architecture / invariants

* Grace trust привязан к UID/SID/incarnation/boot/generation. PASSWORD
  сохраняет timestamp. Revision проверяется на completion.
* GDM использует DirectOnly. KDE/XFCE допускают ограниченный existing-session
  fallback. Публичная регистрация скрыта.
* Invalid desired Grace запрещает full/companion MFA apply, тогда как
  release и ordinary SSH сохраняют независимые ownership, phase и drain proof.

## Completed / validation

* Native KDE/GNOME Wayland, X11 smoke KDE/GNOME/XFCE, wall-clock, reboot,
  два guest s2idle, expiry во время PASSWORD, session/UID isolation и recreation.
* Native LDAP/SSSD online и provider outage, SSH password/key + OTP, sudo/su,
  pkexec. Штатный install/ENABLE/reapply/DISABLE/re-ENABLE/active remove/purge.
* Семь production DEB. Полный CTest: 255 PASS под root, MutationJournal
  отдельно PASS под nobody, четыре systemd SKIP в контейнере. Real PAM 74/74,
  SSSD topology/faillock 56/56.
* Матрица и границы доказательства: [G3 audit](native-mfa-d13/grace-g3/audit.md).
  Предыдущее evidence для invalid Grace: [audit](native-mfa-d13/grace-invalid/audit.md).

## VM / remaining

* Debian 13.8 VM `192.168.1.195` восстановлена: 86 исходных файлов совпадают,
  GDM active/default, REMOVED, dpkg audit пуст, новые password SSH и sudo PASS.
  Fixture accounts, units и рабочий каталог удалены. Private baseline сохранён.
* RTC auto-resume на VM не сработал, обе границы проверены реальным
  s2idle с QMP Shift. Границы native SSSD и modeled binding указаны в аудите.
  Публичный rollout, enrollment и расширение поддерживаемых layouts вне G3.
