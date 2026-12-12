# Debian 13 MFA — приёмка публичных политик, 12 декабря 2026

**E1–E12 отражают исходный объём проверок.** Дополнительные сценарии F1–F4 приведены в конце. База аудита `de723e07`, проверяемый production
snapshot `07bcea5c99a7521667fde6349198446515c8420f`. Ограничения общей регрессии
приведены ниже. [Инструкция](../../mfa-administration.md).

## Изменения и границы

| Решение | Реализация и проверка |
|---|---|
| D1 | `b3b87b5f`, `07bcea5c`. Инвентаризация DM, проверка текущего autologin, проверка nopasswdlogin, отказ при сокращении защиты. На стенде без DM применение прошло. На установленном GDM пройден E5. |
| D2 | Модель sudo, su и polkit сохранена. Новый прогон с этими службами не выполнялся. |
| D3 | `6903b058`. Первый apply без подтверждённого локального TOTP отклонён. Сохранение desired до применения допускается. Административные полномочия зарегистрированного пользователя не предполагаются. |
| D4 | `6903b058`. Ручной отзыв, сохранение при remove, избирательный purge. Временная операция привязана к UID администратора, живёт до пяти минут в памяти daemon. Перед заменой проверяются ticket и версия файла. |
| D5 | `07bcea5c`. Один административный IPC для GUI и CLI. Ручной ввод без QR. Публичный переключатель только в IDENTITY_ACCESS, Grace задаётся числом. Отдельной публичной политики SSH нет. |
| D6 | `b1997392`, `07bcea5c`. Инвентаризация dpkg, признаки сервера и владельцы журнала. После установки сервера на ВМ следующий apply подключил SSH, проверен реальный вход с TOTP. |

Сохранены два владельца MutationJournal. Порядок блокировок для записи TOTP
совпадает с координатором (identity → SSH → PAM). Отдельного хранилища
состояния Applied нет. При запросе статуса после операции выводятся desired,
количество владельцев и консервативная оценка. Только успешный apply
подтверждает необходимые backend в этом проходе.

## Условия

* Debian 13.8 с systemd в отдельных rootless Podman без внешней сети.
  Производственные DEB `0.0.0~public.1`, штатные daemon и CLI. Первые проверки
  CLI и PAM выполнены перед уточнением сообщения о частичном применении и
  предупреждения CLI в `07bcea5c`. Пакеты пересобраны из этого коммита.
* В первом контейнере rollback не завершился при проверке трёх групп FIREWALL
  без NET_ADMIN. Во втором с NET_ADMIN внутри отдельного сетевого пространства
  имён штатные rollback/remove/purge прошли дважды, включая финальную сборку.
  При отсутствии SSH диагностика обычной NET-политики SSH на старте не является
  результатом применения MFA.
* GUI из пересобранного DEB распакован для проверки в Xvfb с библиотеками
  тестового образа. Права /opt/fic после распаковки восстановлены по postinst.
  Проверены штатный GUI и реальный IPC. В контейнере установка через dpkg
  и вход в DE не проверялись. На ВМ пакет GUI установлен, вход в GNOME проверен отдельно.
* После отдельного разрешения на Debian 13.8 VM установлены четыре DEB
  fic, fic-dick, fic-cli и fic-gui. Сверены SHA-256. Штатные GDM и ssh.service.
  Одноразовый LDAP на loopback с StartTLS и проверкой сертификата, SSSD
  с `passwd: files sss`, `shadow: files`. Первый доменный вход отклонён
  из-за завершающего перевода строки в пароле фикстуры. Временная база
  пересоздана с согласованным форматом. Доменный вход проверен до и после
  включения MFA. Для SSH использован настоящий клиент с проверкой ключа
  сервера, для настройки TOTP и изменения политик — установленный fic-cli.
* Прежние [G3](../grace-g3/audit.md) и [local-only](../local-only/README.md)
  относятся к предыдущим snapshot и не заменяют проверки текущей сборки.

## Матрица

| ID | Результат | Наблюдение |
|---|---|---|
| E1 | PASS | На чистом стенде CLI вывел ключ в приватном терминале. Независимый расчёт TOTP тестовым клиентом в памяти. Неверный код оставил статус absent, верный дал confirmed. Файл и подтверждение root:root 0600. Аппаратный телефон не использовался. |
| E2 | PASS | Замена и отмена через CLI с проверкой PAM, запрет последнего отзыва при активной MFA. GUI увидел confirmed, отменил замену и отозвал запись после отключения. CLI подтвердил absent. Отдельно проверен ручной отзыв orphan. |
| E3 | PASS | CLI и GUI включили MFA без SSH, проверена authenticate службы login. На ВМ с SSH через CLI применена MFA, владельцы 1/1. Новый SSH-вход локальной записи с паролем и TOTP прошёл. Reapply прошёл. |
| E4 | PASS | Пакетный daemon без OpenSSH применил System и повторный apply. После установки OpenSSH следующий apply изменил число владельцев с 1/0 на 1/1. Новый SSH-вход с паролем и TOTP прошёл. |
| E5 | PASS | Без DM пройдено. На ВМ AutomaticLoginEnable=true без заданного имени вызвал отказ до первого эффекта, диагностику disable_autologin и 0/0 владельцев. После возврата исходного файла apply прошёл. При активной MFA отклонены отключения disable_autologin и disable_nopasswdlogin. |
| E6 | PASS | При mixed LDAP/SSSD локальный SSH-вход прошёл с паролем и TOTP, доменный с паролем без TOTP FIC. До включения MFA доменный SSH-вход также прошёл. |
| E7 | PASS | CLI принял -1, 0, 1, 60 и отклонил 61. GUI применил 1 отдельно при DISABLE (0/0). На ВМ вход при DISABLE, затем ENABLE и последовательность FULL → замена TOTP → PASSWORD → истечение минуты → FULL в той же сессии GNOME Wayland. После замены и PASSWORD содержимое записи доверия не изменилось, после второго FULL обновилось. |
| E8 | PASS | Инъекция ошибки шага ssh после установки OpenSSH дала Partial application и 1/0. После снятия ошибки повторный apply дал 1/1, новый SSH-вход с TOTP прошёл. |
| E9 | PASS | Инъекция отказа release-pam после сохранения DISABLE оставила RecoveryRequired и 1/0. Пакетный daemon после перезапуска подтвердил это состояние. Два последовательных DISABLE вернули Released и 0/0. |
| E10 | PASS | После restart fic получен Desired ENABLE / Not confirmed, System owners=1 SSH owners=0. |
| E11 | PASS | После DISABLE прошли authenticate службы login и новый SSH-вход с одним паролем. Регистрация сохранилась, повторный DISABLE вернул Released. |
| E12 | PASS | В контейнере с активной System MFA и на ВМ после DISABLE выполнены prepare-uninstall, policy rollback all, dpkg remove и purge. После remove файл остался, после purge исчез. В контейнере контрольная запись без свидетельства сохранилась. |

## Проверки и очистка

* Полная сборка профиля Debian 13 на Ubuntu прошла. Из 264 CTest прошли
  249, пропущены 14, один отказ display_manager_transaction_tests без root.
  Отдельно в изолированном Ubuntu 26.04 с root прошли этот тест, полный
  mfa_enrollment_tests и десять пропущенных тестов. Для двух пакетных тестов
  потребовались аргументы CTest и доступный для записи временный /var/lib.
  В одноразовом Debian 13 прошли ещё три проверки — daemon_singleton_startup_native,
  maintenance_preflight_native и package_pam_hooks_native. В Ubuntu запуск
  Debian daemon корректно отклонялся из-за несовпадения os-release.
* verified_config_service_native_tests при явном запуске в rootless
  Podman с systemd и SYS_ADMIN в пользовательском пространстве имён прошёл
  проверки unit sources, затем завершился с ошибкой
  `vendor fixture public activation/new invocation/READY/cleanup failed`.
  Это не штатное привилегированное окружение harness. Конкретный нарушенный
  предикат общего assert неизвестен. Ни один файл, изменённый относительно
  de723e07, не входит в 65 файлов зависимостей компиляции этой цели,
  fic-core и fic-platform. Новая регистрация MFA в этом тесте не участвует.
  Успех native Activator не подтверждён.
* В профилях Debian 12, Ubuntu 24.04, Ubuntu 26.04, ALT p11 прошли по три
  теста (pam_system_mfa_topology_tests, pam_mfa_activation_state_tests,
  pam_policy_defaults_tests). Видимость политик проверена для пяти профилей
  в pam_dependency_contract_tests. Удалённый CI не запускался.
* ASan/UBSan, профиль Ubuntu 24.04, Debug с -g0, проверка утечек и
  остановка при ошибке. Собраны цели набора unit без метки root.
  Из 108 тестов прошли 107, пропущен sssd_proven_removal_tests.
  Отдельный запуск его же под санитайзерами с root в контейнере прошёл.
  Полная сборка всех вспомогательных целей под санитайзерами прервана
  для экономии диска. Состав запуска CTest сохранён.
* Проверка границы сокета и поиск тестовых секретов вынесены в F2.
* Одноразовые контейнеры fic-public-system, fic-public-release, fic-public-vcsa и fic-public-qt-deps
  удалены вместе с пользователями, файлами регистраций, Xvfb и зависимостями.
  В отчёте нет тестовых секретов или одноразовых кодов.

## Восстановление основной ВМ

GDM открыл Wayland вместо запрошенного X11. Первый тест остановлен до
ENABLE при несовпадении типа сессии. Для E7 выбран фактический GNOME Wayland.
После проверки истечения окна запросы статуса по SSH пересеклись с release.
Первый DISABLE и две попытки резервного таймера вернули
`MFA release preflight: SSH sessions or authentication children are still present`.
После закрытия подключений третий вызов таймера подтвердил
`Desired DISABLE saved. Released`. До завершения release административный
вход без второго фактора был недоступен. Для дальнейших проверок нужен
независимый доступ к консоли. Статус во время release следует собирать
локально на ВМ, не открывая SSH-соединения.

После штатного удаления четырёх DEB удалены 41 добавленная зависимость,
тестовый пользователь, LDAP, временные файлы и таймеры. Возвращены исходные
каталоги SSSD, LDAP и журналы FIC. Сверены все 82 исходных файла по SHA-256,
список пакетов с версиями и отметки ручной установки. Исходные passwd,
shadow и group в NSS снова используют files. Подтверждены REMOVED, пустой
dpkg --audit, активные GDM и SSH, новый вход по SSH с sudo. Временный
каталог проверки на ВМ удалён.

## Повтор E4, E8 и E9 на debian13m1

На базе `68f2496d` (только документация после production snapshot)
собраны Debian 13 DEB. На ВМ установлены fic, fic-dick и fic-cli.
Во время отсутствия SSH управление обеспечивал временный QEMU Guest Agent.
Все операции политики выполнял штатный fic-cli. Порядок счётчиков — System/SSH.

1. **E4, пакетный daemon.** Удалены ssh и openssh-server до установки FIC.
   Локальная регистрация подтверждена через CLI. ENABLE, apply и повторный
   apply дали 1/0. Установка ssh и openssh-server из кэша оставила 1/0.
   Следующий apply дал 1/1. Проверены `PAMServiceName fic-sshd-mfa`, обе
   цепочки AuthenticationMethods и реальный вход с паролем и TOTP через
   loopback с проверкой ключа сервера. DISABLE вернул Released и 0/0.
2. **E8, контролируемый отказ.** После повторного удаления сервера
   пакетный daemon применил System MFA. Для инъекций использован отдельный
   экземпляр daemon через временный systemd override. Он слинкован из тех же
   объектов с заменой объекта PamMfaCoordinator на сборку с
   `FIC_ACTIVATOR_TESTING`. Тестовая инициализация устанавливала существующий
   `setMfaCoordinatorStepHookForTests` для шагов ssh и release-pam.
   Файлы-маркеры действовали исключительно в этой сборке вне пакета.
   После установки OpenSSH отказ ssh дал `applied=0, failed=1`,
   `Partial application: SSH MFA failed, System ownership retained, runtime not confirmed`.
   Статус показал Desired ENABLE / Not confirmed, 1/0. После снятия инъекции
   без перезапуска apply дал `applied=1, failed=0`, 1/1. Проверены sshd -T
   и вход локального пользователя с паролем и TOTP.
3. **E9, сохранённый DISABLE.** Отказ release-pam дал ненулевой результат
   и `RecoveryRequired: DISABLE saved; System PAM release: native injected release-pam`.
   В IDENTITY_ACCESS.conf проверен `mfa_required.status=DISABLE`, в sshd -T
   штатные `pamservicename sshd` и `authenticationmethods any`. После удаления
   инъекции и override запущен пакетный /opt/fic/bin/fic. Он показал
   Desired DISABLE / RecoveryRequired, 1/0. Повторный DISABLE завершил
   освобождение. Ещё один DISABLE также вернул Released. В обоих случаях 0/0.

SHA-256 переданных файлов сверены после передачи.

```text
43b8d05c59232d9480f98f657180bb201b417ad190c140381fc6a6f7287aafd4  fic_0.0.0~public.1_debian13_amd64.deb
122b7b969d9354ecb2c76b4c489f6c8b95d8c4df75f906c57da2e874c757d2d1  fic-dick_0.0.0~public.1_debian13_amd64.deb
a1f15647467eb3876900acb1cf81c265325c5f62d13df69360414c8a6cbfbc5a  fic-cli_0.0.0~public.1_debian13_amd64.deb
353319b77213afded1a46abb9d88458ff275fc1aca0c868940a28e1f466bfbc1  fic-test-only
```

Регистрация отозвана, тестовый пользователь удалён. ВМ возвращена к
выключенному дисковому снимку до теста и запущена. Проверены новый SSH-вход
с sudo, REMOVED, активные GDM и SSH, пустой dpkg --audit, отсутствие
временного агента и рабочих файлов. Совпали SHA-256 списка пакетов с версиями
и сводной ведомости конфигурации PAM, SSH, GDM, NSS и lifecycle. Временный
снимок удалён. В local-lvm до и после проверки доступно 28 893 752 КиБ.

## Дополнительная приёмка F1–F4

База `3630fe0f`, изменения `c35f1d14` и `a454e31d`. Debian 13.8,
debian13m1, управление через QEMU Guest Agent независимо от SSH.
Числа владельцев приведены в порядке System/SSH.

### F1. OpenSSH после remove

Дефект воспроизведён до исправления. После `apt-get remove openssh-server ssh`
без purge dpkg показал `config-files`. Бинарник и unit отсутствовали,
остались /etc/pam.d/sshd и управляемый ucf /etc/ssh/sshd_config (root, 0644).
При подтверждённой локальной регистрации apply вернул
`SSH absence unproven: residual server or MFA resources`.

При повторном remove с исправленными пакетами прошли ENABLE, apply,
повторный apply, Grace 1 и DISABLE (1/0 → 0/0). SHA-256 обоих файлов
сохранились. Дополнительный пустой /usr/bin/sshd привёл к прежнему отказу
и 0/0. Затем сервер установлен снова, участие SSH подтверждено в F4.3.
Условия исключения описаны в [инструкции](../../mfa-administration.md).
Содержимое оставшихся файлов с эталоном пакета не сравнивается.

### F2 и F3. IPC и аудит

* /run/fic root:root 0755, fic.sock root:fic 0660. Прямой
  SOCK_SEQPACKET запрос списка от root и члена fic прошёл. В аудите
  идентификаторы клиентов соответствуют SO_PEERCRED. У пользователя вне
  группы connect завершился EACCES до передачи пакета.
* Неизвестная цель отклонена. Для отдельной записи LDAP на loopback с
  StartTLS прошли getent через sss и общий NSS, в /etc/passwd записи нет.
  Запрос create от root вернул `Unknown local account` без ключа и билета.
* До исправления журнал не различал операции и цели. Теперь общий аудит
  сохраняет время, клиента, разрешённую операцию, проверенную цель при её
  наличии, результат и фиксированную диагностику. При cancel цель берётся
  из ожидающей регистрации клиента. Произвольные поля запроса в аудит
  регистрации не копируются. Служебное поле цели исключено из IPC-ответа.
* Проверены list, create, ошибочный и успешный confirm, replace с отменой
  и с подтверждением, remove, статус и ошибки выбора цели. Начало настройки
  записано как pending. В ответах без полей выдачи ключа и билета, в
  /opt/fic/{config,db,log} (включая MutationJournal и аудит), журнале
  systemd за минуту, снимке /proc/*/cmdline и .bash_history root и
  администратора совпадений с тестовыми ключами, билетами и кодами нет.
  Коды искались как отдельные последовательности цифр. Снимок argv не
  охватывает все краткоживущие процессы.

### F4. Дополнения к E2, E5 и E8

1. Установленный fic-gui в отдельном Xorg на ВМ. Для локальной записи
   без регистрации получен ручной ключ, код рассчитан независимо в памяти
   и подтверждён через GUI. CLI показал confirmed. После применения MFA
   реальный su от непривилегированного пользователя с паролем и TOTP
   запустил id от имени выбранной записи.
2. В установленном SDDM 0.21.0+git20250502.4fe234b-2 включена строка 7
   из /etc/pam.d/sddm (pam_succeed_if.so user ingroup nopasswdlogin).
   Группа была пустой, GDM оставался активным. Проверялось разрешающее
   правило, вход без пароля не выполнялся. Первый apply дал failed=1,
   `sddm: apply disable_nopasswdlogin before MFA`, 0/0. Совпали списки
   файлов с SHA-256 в /etc/pam.d, sshd_config и его .d, /etc/security/fic-mfa*,
   а также параметры authenticationmethods и pamservicename из sshd -T.
   После применения disable_nopasswdlogin через fic-cli повторный apply
   дал 1/1. Пара проверок повторена целиком после удаления оставшегося
   от F2 libpam-sss, из-за которого PAM и NSS первоначально расходились.
3. При первоначальном ENABLE с установленным OpenSSH использован
   существующий тестовый hook на шаге pam в отдельной сборке вне DEB.
   fic-cli вернул ошибку, `applied=0, failed=1`,
   `Partial application: System PAM MFA; SSH ownership retained: native injected pam`.
   Статус Desired ENABLE / Partial application, 0/1. После снятия инъекции
   без перезапуска apply дал 1/1, статус Not confirmed. DISABLE вернул
   Released, 0/0. Временный override удалён, снова запущен /opt/fic/bin/fic.

### Регрессия follow-up

* Сборка Debian 13 и DEB прошла. Обычный CTest из 264 дал 249 PASS,
  14 SKIP, 1 FAIL (display_manager_transaction_tests). Отдельно в
  контейнере с root прошли этот тест и mfa_enrollment_tests.
* ASan/UBSan Debian 13 прошли 7/7 (coordinator, enrollment, аудит,
  IPC paths/protocol/transport, disable_nopasswdlogin). С root отдельно
  прошли DM transaction и enrollment под санитайзерами.
* Debian 12, ALT p11, Ubuntu 24.04 и 26.04, по 6/6 (coordinator,
  enrollment, аудит, три IPC). Root-часть enrollment на этих профилях
  отдельно не проверялась. Полные native Activator/OpenSSH/SSSD suites
  не повторялись.

[CI исходного 3630fe0f](https://github.com/RevoltStar/FIC/actions/runs/48974967208)
на момент проверки прошёл Debian 12/13 и Ubuntu 24.04/26.04. ALT p11
остановился на prelogin_qt_view_tests, `step panel clipped` при 800×600
(Qt offscreen, QtPreLoginViewTests.cpp:108). Тест и prelogin не менялись,
MFA backend в цель не входит. На локальном профиле Debian 13 тест прошёл.
Compiler warnings и sanitizers ещё выполнялись. Локальные коммиты не отправлены.

После DISABLE (0/0) и отключения подавления отозвана регистрация, выполнены
prepare-uninstall, rollback all, remove/purge и удаление тестовых пользователей.
После возврата к снимку совпали SHA-256 списка пакетов с версиями
(`884142e6…5920f604`) и конфигурации PAM, SSH, GDM, NSS и lifecycle
(`95787419…3b750077`). Новый SSH и sudo прошли, dpkg --audit пуст.
GNOME Shell 48.7 установлен, GDM и SSH активны. Состояние REMOVED. Временный агент и стендовые файлы отсутствуют,
снимок удалён.
