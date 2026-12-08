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
