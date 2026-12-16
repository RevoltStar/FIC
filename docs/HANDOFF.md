# HANDOFF

## MFA v2 — локальная самостоятельная регистрация

* main, база 8.2 `44500fdb`. В экспериментальной Debian 13 сборке
  `FIC_MFA_SYSTEM_TESTS=ON` System daemon публикует и снимает только
  `login` под MutationJournal. PAM worker использует общий Store,
  OTP/FIDO и короткую authority lease. Applied означает System-only.
* 8.1.1 проверен в Debian 13 QEMU с одним ext4-диском как vda, затем
  как vdb. Исходный witness дал RecoveryRequired, исправление сохранило
  готовую активацию и retry подготовки после сбоя rename. При изменении
  PAM-файла CAS продолжает проверять текущий device.
* Незарегистрированный субъект с текущим Grant проходит проверку
  локального аккаунта до запроса токена. Enrollment Flow
  публикует Confirmed в той же PAM-транзакции. Штатный account/session
  остаётся у login. Перед публикацией worker повторяет проверки
  eligibility и authority под lease.
  [Контракт и нативная матрица](mfa-v2/pam-self-enrollment.md).
* Штатная и экспериментальная Debian 13 сборки прошли. В обоих
  install staging экспериментальных исполняемых файлов нет.
  Целевой JUnit подтвердил 18 непривилегированных и 8 root-тестов
  без SKIP. В полном root CTest 271 PASS, 5 SKIP и 6 отказов окружения.
  MutationJournal прошёл непривилегированно, пять SSSD evidence checks
  прошли в основном checkout с историей Git.
* Debian 13.8 QEMU прошёл E01–E30 и повтор приёмки 8.1. Для TOTP,
  HOTP и SHA512 URI ZBar декодировал пиксели Linux VT. Оба
  недостаточных размера оставили работоспособную ручную настройку.
* A6 и мобильная часть A7 остаются открытыми. Этап 8.3
  охватывает faillock, sudo, su, polkit и SSSD. SSH, графические
  маршруты и Grace B в эту приёмку не входят.

## MFA v2 — этап 7

* main, база `38ff9ee9`. [Клиенты и приёмка](mfa-v2/administrative-clients.md),
  [OTP и QR](mfa-v2/otp-provisioning.md), [API](mfa-v2/administrative-api.md).
  Только `-DFIC_MFA_CLIENT_TESTS=ON`, тестовый daemon, фиксированный сокет,
  без установки и fallback. Варианты fic-cli-v2 и fic-gui-v2 используют
  общий клиент. API добавляет resolve, editable, remove-key и параметры
  OTP из снимка begin. Lifecycle, CAS и хранение остаются у daemon.
* Debian 13.8, JUnit 5/5 и 7/7 root без SKIP, ASan/UBSan 5/5.
  Следующий код обоих OTP проверен MfaOtp. Переход через границу шага
  воспроизвёл отказ TOTP, в тесте оставлен запас 2 с. QEMU CTAP2 и CTAP1
  через CLI и Qt прошли. Синтетические QR обоих интерфейсов декодированы
  ZBar для 14 сочетаний параметров. Полный локальный CTest без новых
  библиотек дал 252 PASS, 15 SKIP и один отказ display_manager_transaction_tests
  из-за требования root. Отдельно в root-контейнере этот тест прошёл.
* Мобильное приложение, физический скан, время для
  человека, аппаратный FIDO, PAM/SSH, self-enrollment и публикация
  не проверены. A6, A7, A10 остаются открытыми. План в
  ~/fic-mfa-v2-research-followup/.

## fic-prelogin — ширина надписей в кнопках

* Debian 13, offscreen Windows, DejaVu Sans 18 px, ru, 800×600.
  Ряд требовал 694 px. Поля 68+40 увеличивали окно до 802 px, затем
  ограничение панели 744 px сжимало handoff до 290 вместо 308 px.
  Теперь боковые поля вычисляются по минимуму ряда до 34 px на сторону.
* prelogin_qt_view_tests прошёл на Debian 12/13 и Ubuntu 24.04/26.04,
  оба языка, Windows и Fusion, пять разрешений и диалоги. В Debian 13
  проверены также QT_FONT_DPI=120 и снимки offscreen.
* ALT p11 без fontconfig и шрифтов получил ширину 1042. С fonts-ttf-dejavu
  тест прошёл (сокращённая сборка Qt Base). В CI явно ставим DejaVu.

## Debian 13 — совместимость System MFA и запрета пустых паролей

* База `0f35e298`. При фактически действующей System MFA самостоятельная
  политика использует существующие проверки MFA, включая проверку DM
  envelope. Запрет доказывается отдельно в модели без блоков MFA, поэтому
  самостоятельный guard сохраняет владельца после отключения MFA.
* Digest Grace одинаков для двух канонических состояний самостоятельного
  slot. Старому доказательству, созданному с активным slot, нужен штатный
  повторный apply MFA. См. system-mfa-d13.md и mfa-unlock-grace.md.
* Ownership-тест до правки воспроизвёл unsupported pam_fic_unlock_totp.so,
  после правки прошёл. В изолированном Debian 13 driver и реальный libpam
  подтвердили 59/59 проверок, включая SDDM envelope, оба порядка и снятие
  политик. Сценарий полного apply через daemon и CLI не запускался.
* Полная сборка и 9/9 целевых тестов прошли. Полный CTest дал 250 PASS,
  14 SKIP, 1 FAIL. display_manager_transaction_tests прошёл отдельно с root.

## CLI — Bash completion

* База `fa1eda04`. Completion, справка и README сверены с обработчиками.
  Подсказки MFA фильтруют вывод mfa list по операции и состоянию
  регистрации. Completion запрашивает только module list, policy list
  и mfa list. При ошибке IPC статические варианты доступны.
* Регрессия cli_bash_completion_tests проверяет список команд по
  верхнеуровневым ветвям main.cpp и использует заглушку для IPC.
  CMake-установка компонента fic-cli в DESTDIR подтвердила путь
  /usr/share/bash-completion/completions/fic-cli и совпадение файла.
* Сборка fic-cli и 4/4 целевых тестов CLI прошли. Полный CTest дал
  250 PASS, 14 SKIP, 1 FAIL. Тест display_manager_transaction_tests
  прошёл отдельно с root в одноразовом контейнере.

## PAM — отключение disable_root_sddm_login

* База `a68959d6`. Автоматического rollback нет. При исправном журнале
  без активных записей политики отключение допускается, если в доверенном
  каталоге нет sddm либо проверенный файл содержит допустимую топологию
  без исключения root или с исходным required. Общий анализатор apply
  и disable находится в PamSddmRootInspection.h. Правило requisite без
  доказанного владения блокирует отключение. PAM при disable не меняется.
* build-check Debian 13, umask 0022. Сборка и оба целевых теста прошли.
  Полный CTest дал 249 PASS, 14 SKIP, 1 FAIL. Отдельно с root в контейнере
  display_manager_transaction_tests прошёл. Реальная PAM хоста не менялась.

## Debian 13 — определение версии sudo

* Только для sudo --version после очистки окружения задаётся PATH=/usr/bin.
  При отказе выводятся состояние запуска, код запущенного процесса, признаки
  тайм-аута и переполнения при наличии, уникальные сообщения до 512 байт каждое.
* Сборка build-check и 13/13 тестов Sudo, DAC и процессов прошли.
  В одноразовом Debian 13 с sudo 1.9.16p2-3+deb13u5 пустое окружение дало
  exit 139, один PATH дал 0. sudo_native_driver provider определил Classic
  1.9.16p2 через VerifiedProcessExecutor.

## Debian 13 MFA — F1–F4

* main, база `3630fe0f`. В `c35f1d14` учтены обычные оставшиеся файлы
  в состоянии config-files после remove OpenSSH. В `a454e31d` общий
  аудит различает действия TOTP и проверенную цель, включая отмену.
* [Проверки E1–E12 и F1–F4](native-mfa-d13/public-readiness/README.md),
  [инструкция администратора](mfa-administration.md). На Debian 13.8
  пройдены F1–F4, включая прямой IPC, LDAP-цель, GUI → su, SDDM и отказ
  System после успешного SSH. При release используйте независимую консоль.
  ВМ восстановлена, SSH/sudo и контрольные суммы проверены, снимок удалён.
* CTest Debian 13 дал 249 PASS, 14 SKIP, 1 FAIL (DM transaction прошёл
  отдельно с root, как и enrollment). ASan/UBSan 7/7 и два с root.
  Остальные профили по 6/6. CI базы не зелёный, ALT p11 сообщил
  step panel clipped в несвязанном prelogin_qt_view_tests.

## PolicyRegistry — назначение и UNINSTALLING

* База main `a0410c05115bd142e388b7efd78a9fb1694f28dd`. До изменений
  production-фабрика Debian 13 без AUDIT.conf принимала 121 политику,
  log_level переходил из ENABLE в DISABLE.
* Все девять модулей загружаются через Policy. Первый результат хранится
  у конкретного ModuleConfigFileHandler. Назначение сохраняется при rebuild.
  При prepare-uninstall реестр ограничивается до остановки writers.
  Для выдачи значений дополнительно проверяется актуальность файла.
* Собраны fic и целевые тесты. module_registry, policy_execution_planner,
  uninstall_release_order прошли. uninstall_lifecycle пропущен без root,
  прошёл в Podman Debian 13. Там же три запуска fic в UNINSTALLING
  (штатный AUDIT.conf, отсутствие, каталог) подтвердили ограничение IPC,
  отказ выдавать устаревшие значения и запрет apply_all. Без проверки
  удаления пакета.
* После `705643a8` допуск Operational проверяет каждый экземпляр до графа
  и swap. Сбой сохраняет старый реестр, останавливает проход и сохраняет
  признаки уже выполненной записи в IPC. Статический тест IDENTITY_ACCESS
  теперь проверяет вызов общего загрузчика.
* На временных копиях девяти файлов проверены отсутствие, каталог и пустой
  файл. Единичные EACCES и EIO после 8191 байта (strace, GLOBAL/lang)
  до правки давали 121 политику и ложный DISABLE, теперь 0 и ошибку.
  Временная линковка с ловушками на 9 вызовов подтвердила отсутствие
  зависимых операций при ошибках startup/periodic, manual apply, reload
  и mutation. После восстановления SYSCTL.conf ручной apply прошёл.
* Debian 13, полная сборка прошла, 13/13 целевых CTest. Первый полный
  CTest с umask 0022 дал 247 PASS / 2 FAIL / 14 SKIP (старое статическое
  ожидание и требующий root display_manager_transaction_tests).
  После исправления статической проверки полный прогон дал 248 PASS /
  1 FAIL / 14 SKIP. DM и 10 из пропущенных тестов прошли отдельно в
  одноразовых root-контейнерах (Debian 13, writer processes на Ubuntu 26.04).
* Podman Debian 13 с systemd, бинарники профиля с подготовленными библиотеками.
  Реальные IPC prepare_uninstall, рестарт без AUDIT.conf, отказы при неизвестном
  владельце и повреждённом журнале проверены. В отдельной проверке без
  IDENTITY_ACCESS.conf освобождён USER_CREATION, исходные байты useradd
  восстановлены. Прямой вызов проверки SSH MFA подтвердил отказ без NET
  или IDENTITY_ACCESS. Backend, CAS, журнал и порядок rollback не менялись.
  В прогоне после перехода освобождены 93/97 групп, три FIREWALL и PAM
  не прошли из-за отсутствующих nft и fic-password-quality. Полное удаление
  реального пакета не проверено. Один запуск прервался SIGSEGV во время
  повторного копирования библиотек стенда, на неизменяемом наборе повтор прошёл.

## FileHandler — ошибки чтения

* База `main`, `f8269d7f2544f773ef9a8f053d663db78a8fa646`.
  `fic-core` заменяет строки в `loadFile()` только при нормальном EOF.
  Ошибка чтения возвращает false и сохраняет прежние строки.
  При ошибке чтения en.lang менеджер снова выбирает ru.lang.
* Оба новых сценария в `file_handler_options_tests` и `prelogin_texts_tests`
  воспроизвели дефект до правки и прошли после. Отдельная инъекция EIO
  через strace после 8191 байта подтвердила сохранение предыдущих данных.
  Проверены восемь прямых потребителей, в том числе четыре обработчика
  модулей на временных файлах.
* Профиль Debian 13, полная сборка прошла. CTest вне песочницы с umask 0022
  дал 248 PASS, 14 SKIP, 1 FAIL из 263. Требующий root
  `display_manager_transaction_tests` отдельно прошёл в одноразовом
  rootless Podman Ubuntu 26.04. `git diff --check` прошёл.
* Девять конструкторов модулей игнорируют результат начального
  `moduleConf->loadConfig()`. Их поведение при отказе загрузки не менялось.

## Локализация fic-prelogin

* База `main`, `1b26f8d04f85d3ab2948263fc5a4866da0667d40`.
  В `ru.lang` и `en.lang` добавлено по 45 ключей (1083 с прежними).
* Broker однократно загружает `GLOBAL.lang` через `LocalizationManager`.
  Консоль и Qt получают тексты из одного снимка с русским резервом.
  В `envp` передаются только 33 строки окна до первого кадра.
  [Контракт](../fic-prelogin/README.md#язык-интерфейса).
* Профиль Debian 13, сборки с графикой и без неё прошли. Целевые CTest
  `prelogin_*` и `localization_multiline_tests` прошли 6/6, два теста
  Unix-сокетов запускались вне песочницы. При GRAPHICS=OFF отдельно прошёл
  `prelogin_texts_tests`. Проверены ELF, CMake staging и паритет словарей.
  40 offscreen-снимков ru/en в `/tmp/fic-pre-shots`. Проверена геометрия
  от 800×600 до 1920×1080.
* Нет подходящей disposable VM. Реальные EGLFS/KMS, VT, handoff и установка
  пакетов для этой правки не проверены. Контроллер и systemd unit не менялись.

## PCI/USB class catalogs consolidated

* Base `800750e3867f16b3aa02e4509112d665c0eb02b5`; previous consolidation
  commit `daec5852`.
* Human-readable PCI/USB class descriptions live only in
  `fic/src/resources/lang/{ru,en}.lang`. Legacy `PCI_CLASS_ru.txt` and
  `USB_CLASS_ru.txt` and their CMake install rule were removed. `/opt/fic/db`
  remains runtime-only and is created by the DEB/RPM postinst. Historical
  evidence under `docs/` and `tests/integration/*/evidence/` is not rewritten.
* Current class keys: 398 PCI + 78 USB = 476 per language (1038 keys before prelogin localization,
  ru/en sets equal). Follow-up restored USB `0B|00|01`, `0B|00|02` (USB-ICC
  ICCD Rev 1.0 §4.3 Table 4.3-1), `0A|00|01` (CDC NCM 1.1 §5.3 Table 5-3,
  NTB), `0A|00|02` (MBIM NTB, Linux `USB_CDC_MBIM_PROTO_NTB`), `0E|00|00`
  (`usb.ids` Video subclass 00 Undefined) and generic vendor-specific
  `FF|00|01..03`; `0B|00|00` now reads Bulk transfers. Invalid HID
  `03|00|01`/`03|00|02` were removed (HID 1.11 §4.3: protocol has meaning
  only for the boot subclass). PCI: `00|FF|00` marked reserved and
  `0C|03|80` described as no specific programming interface (PCI 2.2
  Appendix D).
* Sources: USB-IF ICCD Rev 1.0 §4.3 Table 4.3-1; HID 1.11 §4.3; CDC NCM 1.1
  §5.3/§6.3; Linux `include/uapi/linux/usb/cdc.h`; USB-IF Defined Class Codes
  (2023-09-22); `usb.ids` 2026-11-25; `pci.ids` 2026-12-11; PCI Local Bus
  Specification 2.2 Appendix D. PCI Code and ID Assignment rev 1.12 was not
  retrievable (live URL 404, archive snapshot HTTP 429).
* Validation: `MultilineConfigFileHandler` loads both files (1038 entries) and
  returns the restored values; `localization_multiline_tests` PASS;
  `git diff --check` clean. Production code and packaging were not changed.
* Remaining: PCI `0B|03|00` (Pentium Pro), `0B|80|00` (Other) and `01|07|01`
  (Serial storage bus) are retained; rev 1.12 could not be retrieved, so their
  revision status is unconfirmed (PCI 2.2 and `pci.ids` do not list 03/80).
  `05|01|00`/`05|02|00` and the other removed USB triples have no class-spec
  evidence of validity and remain removed.

## Verified Config Service Activator: публикация PAM-модулей

* Base `6827505b025861d116bc2084abf2fca6fcb371e4`. Debian 13 SSH MFA
  выставляет executable mappings только для канонических PAM module roots.
  Активатор применяет per-mount атрибуты к detached bind до публикации.
  Единый superblock остаётся read-only. Source `noexec` отклоняется.
* Debian 13 VM `192.168.1.134`, mixed LDAP/SSSD через StartTLS.
  ENABLE, reapply и DISABLE прошли, 2557 параллельных вызовов sudo,
  включая 167 целиком внутри publication, без отказов и loader errors.
  Local MFA и Domain password-only SSH прошли. Открытый SSH пережил
  reapply. После DISABLE прошли штатные входы Local и Domain.
* Целевые Debian 13 CTest 6/6 PASS. Activator unit PASS для Debian 12,
  Ubuntu 24.04/26.04 и ALT p11. Новые native cases загрузки PAM,
  нарушения mount flags и административного `noexec` прошли.
  Общие native Activator/OpenSSH suites остановились на снятии
  чужого mount в тестовых сценариях cleanup. Для Activator тот же
  отказ воспроизведён на исходном HEAD.
* Native baseline с прежними реализациями SSH adapter и Activator:
  98/98 sudo внутри `noexec` publication завершились `PAM_MODULE_UNKNOWN`;
  всего 100 отказов из 1124 вызовов. После baseline потребовался
  recovery из-за EBUSY и незавершённого release. VM восстановлена,
  исходные пакеты и PAM/NSS/SSH сверены, новый SSH/sudo и GDM прошли.
* [Контракт](verified-config-service-activator.md#атрибуты-публикации-pam-модулей).
  [Результаты и методика](native-mfa-d13/local-only/evidence/pam-module-publication/README.md).

## Debian 13 MFA local-only, follow-up F1–F4

* Base `fb21bc64ba755d472b16bf3b2d8e4a50c8ecda3c`, production
  snapshot `cbb4e86102d921aa91e67d5d545ea27d9195e7b5` сохраняется.
* F1. `testUnlockBridge()` выводит argc из массива и покрывает четыре
  поддерживаемые формы. Целевой ASan/UBSan и 14 обычных CTest прошли.
  Полный sanitizer CTest: 97 PASS, 6 FAIL, 2 SKIP. Пять SSSD evidence
  checks не нашли `git`; `pam_dependency_contract_tests` завершился
  с `fixture write failed`. Этот результат относится к прежнему snapshot.
* F2. Production System MFA и staged SSH разграничены с двумя прежними
  исследовательскими renderer APIs. Legacy API сохранены.
* F3. Чистая Debian 13.8 VM `192.168.1.134` прошла GNOME X11 baseline,
  повтор с установленным FIC при MFA OFF, Local MFA, Grace B, Domain
  LDAP/SSSD и штатный DISABLE. После release stock SSSD и обычная
  разблокировка Local/Domain подтверждены. Тестовые ресурсы удалены,
  GDM и GNOME оставлены на VM, новое SSH/sudo и dpkg audit прошли.
  Ошибка D-Bus на предыдущей VM `192.168.1.195` на новой не наблюдалась.
* F4. Для System MFA без SSSD нужны `passwd: files`, `shadow: files`.
  Для mixed route нужны `passwd: files sss`, `shadow: files` и прежние
  prerequisites. Native диагностика называет отклонённую базу; unified
  coordinator возвращает ошибку, сохраняя разрешённое SSH ownership.
* [Контракт, матрица и evidence](native-mfa-d13/local-only/README.md).

## Production Authentication Lockout local-only

* Base `30f2118ef468ceff090ee951fcf080ea6b1fdc51`, production snapshot
  `f89596b1066d9055dca070a643d85449abdd487e`.
* Debian/Ubuntu добавляют `local_users_only` к каждому active owned
  role. Foreign apply и параметры требуют доказанного scope при
  доменном auth provider. Scoped skip в анализаторе не является
  доказательством проверки блокировки или аутентификации. ALT p11
  сохраняет штатное local-only placement. Контракты MutationJournal
  и release сохранены.
* Все три стратегии прошли native Local/LDAP на Debian 12/13 и Ubuntu
  24.04/26.04. Debian 13 также прошла Foreign scope, Local/Domain system
  MFA и active remove/purge настоящих DEB. Staged SSH и privileged
  unlock прошли deterministic tests, native маршруты NOT_TESTED.
* Follow-up F1–F3 `f311e0aa75dac7573ae905295943ced3a876ba5c`.
  Только canonical `pam_localuser.so` без argv классифицирует subject
  по `PAM_SUCCESS` / `PAM_PERM_DENIED`. System MFA проверяет в
  effective account stack один canonical scoped вызов при preauth и
  отсутствие любых вызовов при Authsucc/neutral. Контроли на базовой
  логике воспроизвели ложные положительные результаты. Устаревшие
  ForeignHistory fixtures исправлены, `identity_policy_hierarchy_tests`
  проходит.
* Follow-up полный Debian 13 profile CTest с повторами 259 PASS, 0 FAIL,
  1 SKIP (`verified_config_service_native_tests`). Целевые проверки
  всех пяти профилей прошли. Native staged SSH, privileged unlock,
  ALT domain остаются NOT_TESTED.
* [Матрица, ограничения и evidence](native-pam-local-faillock/acceptance-matrix.md).

## Foreign Quality и Foreign History hardening

* Base `5baee10047c67c624e9ca01e9e4a5d6463093c81`.
  Production snapshot `14587bf60c08f3d38bb0adbcee4c3c564946b015`.
* Production проверяет auth graphs platform scope при обычном admission
  и apply параметров. Внешний Quality как токен для FIC History остаётся
  допустимым при выключенной FIC Quality.
* C2 признаёт внешний History Consumer с `requisite` за штатным Quality
  producer, в том числе в конфигурациях без доменного провайдера.
  При `required` стек может продолжиться после ошибки History, а Rule G
  не доказывает отсутствие физических изменений пароля на пути с
  итоговой ошибкой PAM. Обнаружение прямого правила не
  создаёт ownership или MutationJournal записи для профиля. Параметры
  чужих argv отклоняются.
* После ограничения control flag собран `fic` для профиля Debian 13,
  прошли 6 целевых CTest. Матрица `requisite`/`required`/`optional`
  проверена с доменным провайдером и без него.
* `sameState()` сравнивает всю password evidence. В отрицательном
  контрольном прогоне без восьми сравнений регрессионный тест падал.
  Debian 13 build и десять целевых CTest прошли. Native Debian 13
  Podman: две внешние топологии и пять LDAP-регрессий PASS.
* Debian 12 и Ubuntu 24.04/26.04: нативные сборки и по пять CTest PASS.
  ALT p11 target: daemon и четыре CTest PASS. Временные Podman-ресурсы
  удалены. Расширенный LDAP-прогон за пределами Debian 13 не выполнялся.
* [Аудит и приёмка](native-pam-local-password/foreign-hardening.md).

## Password History и Password Quality local-only

* Base `04e4847ee3d3715b2268ea7507366423633f2867`.
  Production snapshot `a04ec1d45884dd629a6f04e542372788261d2170`.
* Для Debian 12/13 и Ubuntu 24.04/26.04 FIC History и Quality применяются
  только к локальным пользователям. В HistoryInitial Local и NonLocal
  получают токен от разных producers. Rule I привязывает NonLocal
  producer к каноническому hook и существующему ownership. Production
  C2 применяет Rule G, сохраняет canonical History pair и MutationJournal.
* Debian 13: шесть Podman сценариев с настоящими passwd, LDAP/SSSD и
  StartTLS; семь DEB; install, enable, reapply, transitions, DISABLE и
  штатный active remove/purge через установленный daemon в Debian 13.8 VM.
* Debian 12 и Ubuntu 24.04/26.04: нативные daemon/CLI, шесть LDAP/C2
  сценариев и по пять целевых CTest PASS. ALT p11: три целевых CTest и
  stock probe PASS, domain NOT_TESTED, ALT architecture unchanged.
* Полная Debian 13-profile сборка PASS. Подтверждены 257 CTest в разных
  контекстах, три native-проверки остались SKIP. Тестовые ресурсы удалены.
  [Матрица](native-pam-local-password/acceptance-matrix.md) и
  [аудит](native-pam-local-password/audit.md).

## Предыдущая приёмка Grace B

* main. G3-A/B/C и дополнительные F1–F5 Grace B на Debian 13 завершены.
  Для G3 проверялся snapshot `c8ba197274a0c3fe56abc0bae840f922d491fa9c`.
  Локальные G3 commits содержат тестовую обвязку, evidence и документацию.

## Accepted architecture / invariants

* Grace trust привязан к UID/SID/incarnation/boot/generation. PASSWORD
  сохраняет timestamp. Revision проверяется на completion.
* GDM использует DirectOnly. KDE/XFCE допускают ограниченный existing-session
  fallback. Публичная регистрация открыта в текущем snapshot.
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
