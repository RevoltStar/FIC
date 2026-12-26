# Debian 13 System PAM MFA v2

> Опциональный SSH-эксперимент не заменяет принятый System-only
> backend. Текущие SSH-маршруты и отдельный полный повтор матрицы
> System PAM описаны в [приёмке этапа 9](ssh-mfa-stage9.md).

## Публикация и проверка

Экспериментальный System daemon публикует отдельный auth stack в каждом
допущенном сервисе. Изменения ограничены `login`, установленными
`sudo` и `sudo-i`, установленным `su` со штатным `su-l`, а также
`polkit-1` при наличии системного helper. Штатный `su-l` проверяется
как wrapper над `su`. Для отсутствующего `/etc/pam.d/polkit-1` берётся
проверенный vendor-файл из `/usr/lib/pam.d` и эксклюзивно создаётся override.
Общие `common-*` и vendor PAM-файлы остаются исходными. Это ограничивает
публикацию указанными сервисами и сохраняет владельцев общих стеков.

Прежний тип System owner в MutationJournal связывает защищённый scope и
файловые witnesses с одним MutationId. Witness авторизует условную запись
по точным байтам и inode в проверенном каталоге. Перед каждым rename
witness синхронизируется. Запись с прежним scope и тем же поколением
допускает продолжение частичной публикации. Applied требует доказательства
всего scope и действующего профиля. DISABLE проверяет свидетелей в обратном
порядке, восстанавливает исходные байты или удаляет собственный polkit
override. При конфликте CAS возвращает ошибку и сохраняет чужие байты.

Worker проверяет эффективный UID, идентичность штатного executable, PAM
service, PAM_USER, primary и graph proof. Для sudo PAM_USER означает
фактически аутентифицируемого субъекта, обычно инициатора, для su — цель,
для polkit — выбранную authority административную identity. Обычная MFA
использует тот же Confirmed и общий replay state на всех маршрутах. Grant
доступен только для `login` с локальным управляющим tty и доказанной
account eligibility. Lease повторно проверяет профиль, поколение, граф и
identity перед принятием результата.

В Debian 13 установка `libpam-systemd` через `pam-auth-update` может
добавить `session optional pam_systemd.so` в конец `common-session`.
System proof допускает эту штатную строку и включает байты модуля в
digest наряду с остальными входами. Другие control flags, аргументы и
позиции строки выходят за пределы проверенной формы.

## Faillock и NSS

Актуальная [матрица источников для production Debian 13](production-stage11.md#nss-debian-13-115a)
допускает systemd после files на локальной ветви. Ниже описаны испытания 8.3.

| Стратегия | Поведение |
| --- | --- |
| `none` | Локальный пароль и FIC-фактор. Отсутствует парольный tally faillock. |
| `preauth_required`, `preauth_requisite` | Строгий preauth перед локальным паролем и Grant. Только достигнутый PAM_AUTH_ERR от локального primary вызывает authfail. Сброс выполняет проверенный штатный account stack после успешного auth. |
| `authsucc` | System-only форма. Строгий preauth до пароля и Grant. Authsucc после успешного полного локального auth. Поздний account или session отказ может следовать уже после сброса. |

В исходной приёмке 8.3 допускались плоские формы Debian pam-auth-update
и отдельный канонический empty-password guard. Его тело учитывается в
локальной проекции, а исходный slot остаётся под своим владельцем.
Управляемые include-wrapper и активные формы History/Quality описаны
в [follow-up 8.3.1](#follow-up-831). Сторонний drift защищённых файлов
делает authority недействительной. Для несогласованной смены стратегии
сначала требуется снять MFA.
[Linux-PAM 1.7.0, pam_faillock](https://raw.githubusercontent.com/linux-pam/linux-pam/v1.7.0/modules/pam_faillock/pam_faillock.c)

В смешанной конфигурации точный `pam_localuser` отделяет локальный
`pam_unix` от доменного `pam_sss forward_pass`. Только локальная ветвь
входит в FIC-фактор и локальный faillock. Доменный успех требует успеха
`pam_sss`, включая штатный cached success, если SSSD его разрешает.
Неверные данные, неизвестный пользователь и недоступность аутентификации
без кэша не переходят на локальную ветвь.

## Нативная приёмка и границы

Debian 13.8 amd64, Linux 6.12.121+deb13-amd64, QEMU 10.2.1 TCG,
Linux-PAM 1.7.0-5, util-linux 2.41.5-0+deb13u1, sudo 1.9.16p2-3+deb13u5,
polkitd 126-2, libpam-sss 2.10.1-2+deb13u1. Привилегированные операции
подтверждаются UID выполненной команды, вход — UID и loginuid
созданной сессии. [Воспроизведение](../../tests/integration/mfa-v2/system/README.md)

| Проверка | Нативное наблюдение |
| --- | --- |
| Preauth required, preauth requisite, authsucc | Неверный пароль 0 → 1. Ошибка OTP, повтор, отсутствие регистрации, ошибочный Token, ошибочное подтверждение и отмена сохраняют tally. Полный успех 1 → 0. После трёх неверных паролей проверен отказ до выдачи материала регистрации. |
| Empty-password guard | Пустой локальный пароль отклонён. Байты самостоятельного slot сохранились при ENABLE и DISABLE. |
| SSSD online | Локальный primary требует OTP. Доменный primary не вызывает FIC prompt, успешная сессия имеет UID/loginuid 160001. Неверный пароль и неизвестное имя отклонены. |
| SSSD offline | Локальная MFA и self-enrollment работают. Доменный cached success допускается в профиле с credential cache. В профиле без cache доменный login отклоняется. После возврата LDAP доменный вход работает. |
| Частичный ENABLE | Инъекция ошибки rename на `sudo-i` после публикации префикса оставляет Partial, retry под тем же MutationId достигает Applied. Несовместимый исходный граф отклоняется до записи. |

В каждой из трёх форм faillock просроченный Grant сохранил tally 0 → 0.
Отсутствующий файл регистрации и неподтверждённая authority сохранили
ранее накопленный tally 1 → 1. Виртуальный FIDO без устройства тоже
оставил 1 → 1. Поздний отказ `pam_limits` не создал сессию, хотя
успешные auth и account уже сбросили tally 1 → 0. Действующая
блокировка сохранила tally 3 → 3 и остаток Grant.

SSSD проверен с LDAP TLS на loopback VM, в профиле с cache и preauth
requisite и в профиле без cache и faillock. Это не полная матрица SSSD.
Особые sudoers `rootpw`, `targetpw`, `runaspw`, графические агенты
polkit и системные журналы production в этот прогон не включены.
Физический FIDO (A6) и мобильное сканирование (A7) требуют отдельных
испытаний. SSH, DM, Grace B, публикация в пакетах и остальные платформы
относятся к следующим этапам.

### Маршруты и регрессии

| Маршрут | OTP | Виртуальный FIDO | Self-enrollment |
| --- | --- | --- | --- |
| `login`, локальный | TOTP и HOTP, действительная сессия | CTAP1 и CTAP2, действительная сессия | E01–E30, включая Linux VT QR |
| `sudo`, `sudo-i` | HOTP, операция с UID цели | CTAP1 и CTAP2 | Grant сохраняется, операция отклоняется |
| `su`, `su-l` | HOTP, операция с UID цели, отдельная проверка rootok | CTAP1 и CTAP2 | Grant сохраняется, операция отклоняется |
| `polkit-1` | HOTP, pkexec через текстовый агент, проверка UID 0 и replay | CTAP1 и CTAP2 | Grant сохраняется, операция отклоняется |
| `login`, доменный | Делегирование SSSD, FIC prompt отсутствует | FIC-фактор неприменим | Доменная ветвь не входит в Enrollment Flow |

Повторный ENABLE сохраняет поколение. DISABLE оставляет регистрации,
восстанавливает штатный вызов sudo/su/pkexec и работает с отключённым
виртуальным устройством и недоступным LDAP. Чужое изменение в `sudo-i`
оставляет состояние Releasing и сохраняет изменённые байты. После возврата
ожидаемых байтов повторный DISABLE завершает снятие.

| Операция | Desired | System owner | Graph proof | Generation |
| --- | --- | --- | --- | --- |
| Отказ preflight | DISABLE | Отсутствует | Исходная форма не допущена | 0 |
| Сбой rename на `sudo-i` | ENABLE | Подготовлен, часть файлов опубликована | Partial | G |
| Retry, reapply, restart daemon | ENABLE | Подтверждён | Applied | G |
| Внешняя несовместимая смена faillock | ENABLE | Сохранён для снятия | RecoveryRequired | G |
| Конфликт при DISABLE | DISABLE | Сохраняется до окончания release | Releasing | G |
| Завершённый DISABLE | DISABLE | Снят | Released | 0 |
| ENABLE после штатной смены faillock | ENABLE | Новый | Applied | Больше G |

Отдельный повтор этапов 8.1 и 8.1.1 проверяет reboot и перенос того же
диска с vda на vdb, включая retry после сбоя rename и отказ публикации
activation snapshot. Этап 8.2 подтвердил E01–E30. Для трёх OTP-профилей
ZBar декодировал пиксели Linux VT, а нехватка ширины или высоты
сохраняла ручную настройку.

На стенде с TCG один обычный HOTP-прогон дал приблизительно 2,5 с для
sudo, 2,6 с для su и 3,6 с для pkexec. После DISABLE те же проверки
занимали 0,44, 0,42 и 0,69 с соответственно. Эти значения включают
PAM conversation, serial RPC и задержку подачи ответов, поэтому
не измеряют удержание StoreLock. В отдельном сравнении на пяти вызовах
медиана административного status с proof выросла с 691 до 793 мс,
медиана HOTP login с реальной сессией — с 2026 до 2414 мс.
Отдельный замер graph proof, Busy и удержания StoreLock, сравнение с
результатами MFA v1 и production-аудит остаются открытыми.

A8 подтверждён для указанных файловых и LDAP/SSSD конфигураций.
Коллизии UID и FQ name в смешанном каталоге требуют отдельной приёмки.
A10 подтверждён в части экспериментального IPC, drift/CAS и снятия
без валидного провайдера. Upgrade, remove, reinstall и purge
экспериментальной MFA v2 на пакетном уровне остаются открытыми.

Обычная и экспериментальная Debian 13 сборки прошли. В обоих install
staging экспериментальные исполняемые файлы отсутствуют. Локальная
обязательная выборка CI дала 8/8 обычных и 8/8 storage-тестов без SKIP.
ASan/UBSan применены к изменённым реализациям анализатора и verifier и
к тесту топологии. В широком непривилегированном CTest три проверки
отказали из-за прав на файлы установки и тестовые фикстуры, затем
прошли с root в одноразовом builder. Нативные tests package hooks,
daemon singleton и maintenance preflight в этом builder пропущены.

## Follow-up 8.3.1

Управляемые `fic-faillock-*` проверяются по тому же каноническому формату,
который использует `PamAuthUpdateTopologyManager`. Проверяются все четыре
слота, единые стратегия и MutationId, позиции include и завершённая запись
владельца в witness-aware журнале PAM-политик. Runtime proof сохраняет
исходные байты слотов и проверяет account reset отдельно от auth. System MFA
владеет проекциями сервисов, а общие стеки и файлы провайдеров остаются под
владельцами соответствующих политик.

Для History и Quality используется read-only снимок C2 и тот же
символьный анализ password stack. Различаются штатный History Initial,
Quality, требующий токен History при совместной работе и прямой штатный
distro Quality. Снимок связывает источники password rules, состояние
выбора профилей, слоты и настройки провайдеров. Для зарегистрированного
пользователя обработка обязательной смены пароля остаётся у штатного
`login`. Для самостоятельной регистрации account eligibility по-прежнему
проверяется до выдачи или принятия регистрационного материала.

Экспериментальный gate вызывает штатные policy writers под эксклюзивной
authority lease. Для изменения структуры History/Quality и несовместимой
смены присутствия или стратегии faillock требуется Released до вызова
writer. Сохранение intent и фактический apply остаются разными операциями.
Экспериментальный gate также требует Released перед apply/reapply
обычных параметров History/Quality.
Изменение обычного числового параметра допускается после проверки уже
действующей стратегии. Перед обновлением activation proof сверяются
целевой Applied owner записи провайдера, точный результат штатного
изменения одного параметра и прежний граф с исходным `faillock.conf`.
Поколение сохраняется. Out-of-band drift и промежуточная запись после
прерванной публикации не переутверждаются автоматически.

### Нативные сценарии

В Debian 13.8 QEMU исходные профили установлены из packaged hooks.
Реальные writer и C2 coordinator применили каждую строку таблицы в
госте. В каждую строку входил independent empty-password guard.

На бинарнике 8.3 получен `SystemBaseline` в двух независимых прогонах.
В первом штатный writer сформировал управляемый
`preauth_requisite`. Во втором C2 coordinator активировал History и
Quality без managed faillock. Оба отказа оставили Released,
нулевое поколение и исходные байты `login`.

Фактический files-only `common-auth` содержит `include` preauth,
`pam_unix` с `success=2`, `nullok` и `try_first_pass`, затем `include`
authfail, штатные deny/permit, `include` authsucc и `substack` независимого
guard. `common-account` начинает со штатного `include fic-faillock-account`.
Нейтральный slot содержит `optional pam_deny.so`. Для обеих preauth
стратегий активны preauth, authfail и account. Для authsucc активны
authfail и authsucc. Активные слоты каждой формы содержат один MutationId,
который проверяется по Applied записи владельца faillock.

В `common-password` отдельная Quality использует `fic-password-quality`.
Отдельная History использует локальный gate и `fic-password-history-initial`.
В совместной форме Quality предшествует локальному consumer History с
`use_authtok`. Все выбранные слоты проверяются по C2 journal ownership,
включая согласованность пары History.

| Управляемый faillock | History | Quality | ENABLE | Login | Self-enrollment | Password change | DISABLE |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Нейтральные hooks | DISABLE | DISABLE | PASS | PASS | PASS | — | PASS |
| `preauth_required` | DISABLE | DISABLE | PASS | PASS | PASS | — | PASS |
| `preauth_requisite` | ENABLE | ENABLE | PASS | PASS | PASS | PASS, в том числе обязательная | PASS |
| `authsucc` (login-only) | DISABLE | DISABLE | PASS | PASS | PASS | — | PASS |
| Нейтральные hooks | ENABLE (History Initial) | DISABLE | PASS | PASS | PASS | — | PASS |
| Нейтральные hooks | DISABLE | ENABLE | PASS | PASS | PASS | — | PASS |

В совместном сценарии `passwd` отклонил слабый и ранее использованный
пароли. После штатной обязательной смены пароля `login` создал сессию
с новым паролем и существующим HOTP. После DISABLE History продолжила
отклонять повтор старого пароля. Общие PAM-файлы и чужие slots
совпали побайтно до ENABLE и после DISABLE.

Нативный управляемый `preauth_requisite` дополнительно прошёл матрицу
неверного OTP, повтора OTP, Token, отмены, блокировки и reset. В
управляемом `authsucc` проверен виртуальный FIDO. Полный успех сбросил
tally, а вход без устройства оставил ранее начисленную попытку.

| Операция | Фактическая мутация | Authority | Generation | Результат |
| --- | --- | --- | --- | --- |
| Reapply действующей стратегии | Запущен штатный writer, граф совпал | Applied | Прежнее | PASS |
| Несовместимая стратегия, включение или снятие | Writer не запущен, PAM, оба журнала и activation proof совпали | Applied | Прежнее | Отказ |
| `deny`, `fail_interval`, `unlock_time` | Штатный writer обновил параметр, System обновил proof | Applied | Прежнее | Login и self-enrollment прошли |
| Смена стратегии при Prepared | Writer не запущен после отказа rename | Partial, затем Applied после retry | Прежнее | Отказ смены, успешный retry |
| Сторонний drift | Изменён account stack | RecoveryRequired до возврата исходных байтов | Прежнее | Восстановлен прежний proof |
| Изменение History/Quality при Applied | Writer не запущен | Applied | Прежнее | Требуется Released |
| DISABLE, смена стратегии, ENABLE | Штатный writer изменил стратегию после release | Released, затем Applied | Новое при ENABLE | Login с прежним HOTP прошёл |

Desired intent для штатных операций подчиняется прежнему контракту FIC.
Отказ в apply сохраняет защищённые объекты и не служит откатом intent.

Повторно прошли нативные login с TOTP, HOTP, CTAP1 и CTAP2, reboot
и перенумерация устройств этапов 8.1–8.1.1, все E01–E30 этапа 8.2
с обеими границами Linux VT QR, sudo/sudo-i/su/su-l/pkexec с OTP, CTAP1
и CTAP2 и LDAP/SSSD с кэшем и без него. Обе сборки и install staging прошли.
Обязательные локальные выборки GitHub Actions дали 9/9 обычных и 9/9
storage-тестов без SKIP. ASan/UBSan прошли для изменённых verifier,
анализатора и их topology tests.

Широкий root CTest дал 273 PASS, 4 SKIP и 7 FAIL. MutationJournal прошёл
при повторе без root, I1–I5 прошли при проверке с историей Git. Остался
отказ `package_writer_processes_tests` в rootless builder. Базовый
[GitHub Actions 49758430500](https://github.com/RevoltStar/FIC/actions/runs/49758430500)
завершился success.

### Внутренние замеры

Временные probes записывали имя операции и время в микросекундах.
Человеческое время между prompts и ответами исключено. Оба прогона
использовали один инструментированный бинарник, Debian 13.8, Linux
6.12.121+deb13-amd64, QEMU 10.2.1 TCG с двумя vCPU и отдельный гостевой
ext4-диск с `cache=none`. Файл диска находился на хостовом tmpfs.
Files-only соответствует форме 8.2. Managed использует
`preauth_requisite`, History, Quality и independent empty-password guard,
созданные штатными writers. В каждом прогоне было пять завершённых HOTP
login и Enrollment Flow и три случая конкуренции за StoreLock.

Границы probes — `SystemLogin::graph`, `Authority::read`, проверка HOTP
после получения ответа, `MfaEnrollmentFlow::begin` и `confirm` после
ответа, захват и снятие StoreLock и authority lease. Busy измерен при
удерживаемом StoreLock. Вложенные операции измерены отдельно. Их значения
нельзя складывать.

| Операция | Наблюдений в каждой среде | Files-only, медиана / максимум, мс | Managed, медиана / максимум, мс |
| --- | ---: | ---: | ---: |
| System graph proof | 164 | 630,87 / 916,00 | 726,86 / 1122,92 |
| Runtime authority | 164 | 641,05 / 1046,61 | 736,77 / 1195,82 |
| HOTP verification и публикация | 5 | 603,17 / 742,74 | 730,22 / 962,02 |
| Enrollment begin | 5 | 4593,92 / 4873,96 | 5434,14 / 5919,65 |
| Enrollment confirmation | 5 | 3183,03 / 3674,78 | 3833,21 / 3964,86 |
| Удержание StoreLock | 70 | 9,68 / 2914,46 | 9,49 / 3327,15 |
| Удержание authority lease | 30 | 1214,36 / 2911,03 | 1390,46 / 3197,01 |
| Busy при удерживаемом StoreLock | 3 | 2001,11 / 2002,53 | 2002,47 / 2002,49 |

В этом прогоне managed graph proof добавил около 96 мс к медиане.
Медиана удержания StoreLock осталась около 10 мс, а наблюдаемый максимум
достиг 3,33 с. Длительные операции включали вложенную проверку authority
и постоянную запись. Busy в обеих конфигурациях занял около 2 с.
Сопоставимой серии для MFA v1 не было. Измерения TCG не дают основания
изменять CAS, durability или вводить кеш authority.
