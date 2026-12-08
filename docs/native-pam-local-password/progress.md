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

До включения History scope нужно согласовать standalone provider
inspection с auxiliary producer, доказать consumer hook shape и
обновить оба package hooks. Сборка wiring driver прошла. Прошли
4 CTest: analyzer, executor, wiring, package release.

## Проверки

- `sha256sum -c SHA256SUMS --quiet` в research tree и SHA-256 исходного
  архива прошли.
- Шесть targets Debian 13 собраны в `build-check`. CTest с `umask 022`
  прошёл 6/6: slots, profile, attach validator, executor, wiring и
  package release. При исходном umask wiring-тест отклонил group-writable
  fixture provider, повтор в ожидаемом контексте прошёл.
- Rootless Podman подтверждён через escalated sandbox. Имеются исследовательские
  образы Debian 13 клиента и OpenLDAP. На этом этапе контейнеры не запускались.
- NOT_TESTED: реальный локальный и LDAP парольный E2E через production FIC,
  полный CTest и native DEB lifecycle, остальные платформы и ALT regression.

- После адаптации snapshot повторно пройдены build и CTest
  `pam_password_topology_executor_tests` на Debian 13.
