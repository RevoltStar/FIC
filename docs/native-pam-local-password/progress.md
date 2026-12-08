# Password History / Quality local-only

## P1, часть Quality

В штатном C2 Quality slot каждый вызов `pam_pwquality` содержит
`retry=3 local_users_only`. Строгий parser отклоняет старое тело без этого
аргумента и изменённые аргументы. Quality остаётся производителем
`PAM_AUTHTOK`. Для C2-совместимых Debian и Ubuntu объявлен local-only
scope. Собственный FIC activation profile получил тот же аргумент.

## P1, происхождение HistoryInitial

C2 snapshot сопоставляет точный блок из четырёх правил в generated
stack, обе секции установленного package profile, единственный
HistoryInitial include, активный слот и существующую точную
Prepared/Applied journal binding. Только при эксклюзивном выборе
HistoryInitial прямой producer исключается из ForeignQuality.
Проверены canonical shape, отсутствующий profile, второй прямой provider,
нарушение смежности jump и слот с чужим marker id.

## P1, Rule G

Добавлен режим символического доказательства для local-only History.
Проверены split HistoryInitial, Quality + History и ForeignQuality +
History, включая порядок получения токена, штатный password provider и
существование успешного пути каждого поддерживаемого subject. Доменный
успех `pam_pwquality local_users_only` учитывается как получение токена.
Отказ классификации, обход по PAM controls, неверный producer и
неприменимость History к доменной ветви покрыты тестами.
Debian 13 build и `pam_control_flow_analyzer_tests` прошли.

## P1, production C2 postcondition

Production factory добавляет проверку эффективных стеков штатных
password services к существующему semantic gate C2 для LocalUsersOnly
History. Rule I сверяет физические источники и количество provider
rules на каждом входе. После публикации отказ gate приводит к
существующей компенсации, что подтверждено executor test. Native
wiring driver использует production factory.

## P1 activation и Debian 13 functional acceptance

Local-only History включена в Debian/Ubuntu profile и обоих packaged
hooks. Classifier подтверждает канонический Consumer hook. Auxiliary
producer исключён из provider inspection Quality только при точном
эффективном блоке HistoryInitial. Семантический verifier требует
`local_users_only` на управляемом Quality slot.

В Debian 13 Podman прошли отдельные History-only, Q+H, Quality-only,
OFF, ForeignQuality и production C2 transitions. Реальный passwd,
PAM login и StartTLS bind подтвердили результат для домена. Доменные
операции сохранили существующий opasswd побайтно. OFF подтверждён
со штатным stock pwquality, который нужен тестовому SSSD password
stack как источник токена. Evidence включает первый OFF без этого
producer и причину отказа baseline.

Полная сборка и CTest запущены повторно после исправления списка
исходников SSH test targets. Native compile отдельного legacy wiring
gate столкнулся с конфликтом Qt versionless alias. Для headless
wiring harness отключён графический fic-prelogin. P2 native DEB
lifecycle и P3 cross-platform ещё открыты.

## Проверки

- `sha256sum -c SHA256SUMS --quiet` в research tree и SHA-256 исходного
  архива прошли.
- Шесть targets Debian 13 собраны в `build-check`. CTest с `umask 022`
  прошёл 6/6: slots, profile, attach validator, executor, wiring и
  package release. При исходном umask wiring-тест отклонил group-writable
  fixture provider, повтор в ожидаемом контексте прошёл.
- Rootless Podman подтверждён через escalated sandbox. Имеются исследовательские
  образы Debian 13 клиента и OpenLDAP. На этом этапе контейнеры не запускались.
- NOT_TESTED: полный CTest, native DEB lifecycle, остальные платформы и ALT regression.

- После адаптации snapshot повторно пройдены build и CTest
  `pam_password_topology_executor_tests` на Debian 13.


## Штатный package lifecycle и межплатформенные прогоны

Доступ к выделенной ВМ на 192.168.1.195 и прежнем 192.168.1.196 и к
гипервизору на 192.168.1.200 не установлен. Изменений на ВМ не было.
Debian 13 rootless Podman запускает `systemd` как PID 1 и отвечает
`SystemState=running`. Для этого окружения подготовлен
`pam_c2_systemd_lifecycle_gate.sh`. Он использует production DEB и
установленный daemon через fic-cli. Lifecycle ещё выполняется после
готовности пакетов, предварительный systemd probe удалён.

Переиспользуемые образы cross-platform собираются из базовых образов
соответствующих дистрибутивов. Нативный Debian 12 wiring driver собран
в Debian 12. Запущены native LDAP gate этого драйвера, Ubuntu gates,
ALT targeted build/CTest и общий Debian 13 CTest после сборки.


Debian 12 завершил шесть LDAP/C2 сценариев в нативном окружении.
Отдельный прогон production option policy доказал `remember=7` и
`enforce_for_root` в Initial и Consumer. Первую попытку остановил
отсутствующий coordinator factory тестового driver. После подключения
того же factory, который использует daemon, прогон прошёл и штатно
вернулся к None.

ALT p11 target: три CTest PASS. Нативный stock probe подтвердил
`pam_tcb`, `pam_passwdqc` и `control`. Production ALT не менялся.

Debian 13 full build завершён. Первый полный CTest выявил устаревшие
ожидания packaging static check и ограничения sandbox на локальные
сокеты. Packaging check теперь сверяет канонические правила в обеих
фазах всех трёх hooks и прошёл. Полный suite перепроверяется без этих
sandbox-ограничений. Первый package builder отказал до сборки из-за
формата версии. Повтор с SemVer `0.0.0-c2local.1` выполняется.

Ubuntu 24.04 прошла шесть native LDAP/C2 сценариев, включая ForeignQuality
и оба направления HistoryInitial/Consumer. Сборки production daemon/CLI
Debian 12 и Ubuntu 24.04 ещё выполняются. Ubuntu 26.04 строит test image.

Полный Debian 13-profile CTest на Ubuntu 26.04 без sandbox-ограничений
на локальные сокеты дал 245 PASS, 14 SKIP и 1 root-only FAIL.
Десять SKIP перепроверены под root в одноразовом Debian 13 и прошли.
Единственный root-only FAIL, display manager, прошёл в отдельном
Ubuntu 26.04 контейнере с совместимым Qt ABI. С учётом повторов
256 тестов прошли, четыре systemd-native checks остались SKIP. [Regression evidence](evidence/regression/).
