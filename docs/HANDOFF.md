# Debian 13 privileged unlock bridge

### Current base

* branch `main`; текущая правка основана на `ca096ef9` (поверх заданного `47e8287e`).
* Delivery commit — `HEAD` после фиксации этой правки; push запрещён заданием.

### Current task

Privileged unlock readiness gate закрыт для штатных password routes Debian 13:
KDE X11/Wayland, XFCE X11, GNOME/GDM Wayland/Xorg. Полный отчёт и обезличенный
evidence: `docs/native-mfa-d13/privileged-unlock/README.md`.

### Accepted architecture / invariants

* `mfa_required` остаётся скрытой; Grace B и общая защита альтернативных маршрутов
  не реализованы. Существующие System/SSH backend и два journal owner сохранены.
* KDE stock QML не обеспечивает надёжный второй secret prompt: используется
  существующий SingleInput — пароль с шестизначным OTP в конце. XFCE/GDM — два prompt.
* Общий bridge KDE/XFCE проверяет только TOTP через UID-bound helper. Primary,
  включая SSSD, остаётся в исходном PAM transaction. GDM использует штатный root worker.
* Helper `/usr/libexec/fic/fic-unlock-totp` root:root 04755; module 0644;
  fixed PAM service в private `/opt/fic/share/unlock-pam`. `/opt/fic` не открывается.
  Нет arguments/user-selected service/path, пароль helper не получает.
* Fixed Google TOTP/store, строгий TOTP-only формат, timeout, per-UID admission
  deadline в `/run/fic-unlock-totp`; нет success cache, daemon IPC или третьего owner.
* KDE не вызывает account; успешный unlock не сбрасывает tally. GDM/XFCE его
  сбрасывают. Required failure уже начатой PAM-транзакции reset не отменяет.

### Completed / changed areas

* Helper/module, shared credential validator, topology/analyzer/preflight,
  Debian install/dependencies/modes, unit/static/native tests и документация.
* Guarded reproducible GUI harness; seed core driver переведён с argv на stdin.
* LDAP fixture ограничивает только свой slapd до 1024 FDs: Docker NOFILE=1073741816
  вызывал попытку ~60GB allocation. Production FIC limits не менялись.

### Validation

* Полная `cmake --build build-check -j2` PASS, профиль debian-13.
* Финальная targeted CTest: 12/12 PASS, 0 SKIP; PAM/SSH topology, analyzer,
  coordinator, rollback и static checks. Использовать `umask 022` для fixtures.
* Native helper 21/21; полные GUI матрицы KDE/GNOME X11/Wayland и XFCE X11 PASS.
  Дополнительный final none smoke KDE/XFCE PASS. Фактический locker state + кадры.
* Real GUI faillock: KDE обе preauth стратегии, GDM required, XFCE requisite PASS;
  точные tally, locked account, административное восстановление.
* Реальные DEB/System/SSH gates: local/required и LDAP-SSSD/requisite PASS,
  включая non-root SingleInput, provider outage/cache guard, partial failures,
  reapply/DISABLE и uninstall с сохранением config и rolled_back owners.
* Python compilation, shell syntax, staged/unstaged `git diff --check` PASS.
* Полная sandbox CTest ранее: 10 FAIL/17 SKIP из 249 (AF_UNIX EPERM/root guards,
  SSH fixture; свой path-layout failure исправлен, rerun PASS). В расширенной
  группе остался FAIL `mutation_journal_tests`: SSH release predecessor provenance.
  `MutationJournal.cpp` не менялся; сравнение updatedAtEpoch требует отдельного разбора.
  Auto-review отклонил широкую CTest вне sandbox; её не обходили.

### Remaining / test VM

* Product readiness всё ещё требует Grace B/alternative-route gates. Не заявлять
  biometric/smartcard, domain GUI, RDP/VNC GUI или другие дистрибутивы.
* Собственный процесс пользователя реально смог сделать logind unlock без PAM;
  это граница контроля уже открытого сеанса, не операция TOTP bridge.
* Выделенная VM `admsys@192.168.1.196`: все unsafe tests явно разрешены пользователем.
  После тестов MFA ABSENT, faillock slots neutral; DMs остановлены, контейнер удалён.
  Static test payload и root-private `/root/fic-unlock-fixture.json` сохранены;
  credentials не экспортировать. Source/build: `~/fic-unlock-src`, `~/fic-unlock-build`;
  unified driver: `~/fic-unlock-ssh-build`; DEBs: `~/fic-unlock-debs`.
* Native package evidence на VM: suffixes `20261203T184552Z-58816` (local) и
  `20261204T152027Z-100798` (SSSD), `~/fic-unlock-src/build-package-lifecycle/`.
