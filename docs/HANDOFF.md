# HANDOFF

## Текущая задача: локальные Password History и Password Quality

* Base `04e4847ee3d3715b2268ea7507366423633f2867`.
* Выполнена часть P1 для Quality: C2 slot требует канонический аргумент
  `local_users_only`. Профили Debian 12/13 и Ubuntu 24.04/26.04 объявляют
  `LocalUsersOnly`. Такой же аргумент задан в пакетном FIC activation profile.
* Rule I на уровне C2 snapshot распознаёт HistoryInitial domain producer
  при канонических installed profile и generated block, единственном
  прямом правиле и точной привязке active slot к Prepared/Applied.
  При отсутствии этих доказательств producer не получает исключение.
* Rule G получил отдельный режим для классифицированных Local/NonLocal
  путей, раздельных producers и штатных password providers. Debian 13
  `pam_control_flow_analyzer_tests` прошёл, включая split и ForeignQuality.
* Production C2 вызывает Rule G и проверяет источники/число providers
  при admission, промежуточных состояниях и повторном применении после
  выбора LocalUsersOnly для History. Native wiring driver использует тот
  же factory. Тест отказа после публикации подтвердил компенсацию.
* History hooks и local-only scope включены для Debian/Ubuntu C2.
  Provider inspection отличает auxiliary role от Quality. На Debian 13
  Podman прошли History-only, Q+H, Quality-only, OFF с рабочим stock
  stack, ForeignQuality и transitions. Настоящие passwd, SSSD и LDAP.
* Нативные Debian 12 и Ubuntu 24.04 прошли шесть LDAP/C2 сценариев.
  Debian 12 также подтвердил remember=7 и enforce_for_root в обеих
  History variants. Production daemon/CLI сборки идут. Ubuntu 26.04
  готовит test image.
* Полная сборка Debian 13 PASS. CTest без sandbox-ограничений на локальные
  сокеты дал 245 PASS, 14 SKIP и 1 root-only FAIL. Из пропущенных десять
  отдельно прошли под root в Debian 13. Сборка production DEB идёт.
* ALT p11: targeted regression 3/3 и наблюдение stock local-only
  password stack в нативном контейнере. ALT Domain NOT_TESTED.
* VM и Proxmox недоступны на прежних адресах. В изолированном Debian 13
  Podman действующий systemd подтверждён как PID 1. Lifecycle gate с
  установленным daemon поставлен в очередь после готовности production DEB.
  [Матрица](native-pam-local-password/acceptance-matrix.md).

## Предыдущая приёмка Grace B

* main. G3-A/B/C и дополнительные F1–F5 Grace B на Debian 13 завершены.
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
* Follow-up: GDM X11 с реальным online-only LDAP/SSSD прошёл initial FULL,
  PASSWORD и FULL refresh. LDAP outage в действующем PASSWORD окне
  отклонён со статусом 9, normal unlock вернулся после запуска LDAP.
  После reboot новый FULL дал PASSWORD без продления и обычный logout.
  SSH password+OTP, publickey+OTP и неверный OTP сохранили trust побайтно.
* Артефакты сверены с предыдущим production snapshot. Новые production
  изменения не потребовались. Финальный active remove/purge PASS, 97 групп.
* Матрица и границы доказательства: [G3 audit](native-mfa-d13/grace-g3/audit.md).
  Предыдущее evidence для invalid Grace: [audit](native-mfa-d13/grace-invalid/audit.md).

## VM / remaining

* Debian 13.8 VM `192.168.1.195` восстановлена: 86 исходных файлов совпадают,
  GDM active/default, REMOVED, dpkg audit пуст, новые password SSH и sudo PASS.
  Fixture accounts, units и рабочий каталог удалены. Пакетные версии
  и исходные SSSD cache файлы совпали. Private baselines сохранены.
* RTC auto-resume на VM не сработал, обе границы проверены реальным
  s2idle с QMP Shift. На этой VM BOOTTIME и MONOTONIC почти совпали,
  поэтому native различимость часов не подтверждена. CLOCK_BOOTTIME
  установлен по production-коду. Границы SSSD и modeled binding в аудите.
  Публичный rollout, enrollment и расширение поддерживаемых layouts вне G3.
