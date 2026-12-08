# Password History / Quality local-only

## P1, часть Quality

В штатном C2 Quality slot каждый вызов `pam_pwquality` содержит
`retry=3 local_users_only`. Строгий parser отклоняет старое тело без этого
аргумента и изменённые аргументы. Quality остаётся производителем
`PAM_AUTHTOK`. Для C2-совместимых Debian и Ubuntu объявлен local-only
scope. Собственный FIC activation profile получил тот же аргумент.

Актуальный код требует комплексной правки History. Прямой
`pam_pwquality` в `common-password` учитывают счётчики attach validator
и classifier. Исключать его из Rule I по одному аргументу
`local_users_only` нельзя. Для HistoryInitial одновременно нужны
проверки канонического package hook, selected profile, owned slot и
расположения правил в сгенерированном графе. Rule G должен отдельно
проверить успешный local и поддерживаемый nonlocal path, включая наличие
токена до `use_authtok` и фактический штатный password provider. После
этого можно переключать пакетные History hooks.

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
