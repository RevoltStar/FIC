# Аудит local-only password policies

Production snapshot `a04ec1d45884dd629a6f04e542372788261d2170`.
Охват и текущие статусы приведены в [матрице](acceptance-matrix.md).

## Архитектурные инварианты

| Инвариант | Реализация и проверка |
|---|---|
| Managed slots | Quality использует `retry=3 local_users_only`. HistoryInitial и History consumer сохраняют исходные тела, marker identity и парное владение |
| Независимость | History-only использует два token producers. Доменный producer остаётся частью HistoryInitial hook, не включает FIC Quality и не попадает в её provider set |
| Rule I | Полный canonical hook, selected profile, generated block, один прямой producer и существующая Prepared/Applied binding отличают HistoryInitial от ForeignQuality |
| Rule G | На штатных сервисах проверяются локальное применение History, успешный парольный provider соответствующего subject и токен до `use_authtok`. Неопределённый subject и неподтверждённое исполнение отклоняются |
| C2 и MutationJournal | Текущие planner, coordinator, ownership и compensation сохранены. Новая проверка применяется к текущим и промежуточным состояниям |
| ForeignQuality | FIC сохраняет stock selection и её правила. После DISABLE сгенерированный внешний стек совпал с исходным |
| ALT | Production paths ALT прежние. Targeted CTest 3/3 и stock placement подтверждены. Native domain password-change на ALT не проверялась |

## Native password checks

Нативные Podman fixtures Debian 13, Debian 12 и Ubuntu 24.04
использовали штатный passwd, PAM, SSSD LDAP и StartTLS bind. Проверки
прошли для History-only, Quality-only, Q+H, OFF, ForeignQuality и
основных переходов C2. Успешные доменные операции сохраняли локальное
хранилище History побайтно. Вторая попытка OFF на Debian 13 сохранила
штатный Quality provider, нужный этой SSSD fixture для получения токена.
Первую попытку без producer сохранили как ограничение baseline.

В состоянии OFF штатный password provider остаётся ответственным за
свои ограничения. ForeignQuality может применять собственные требования
к доменным паролям. FreeIPA вне scope.

## Сборка, регрессии и cleanup

Full Debian 13-profile build и unprivileged CTest выполнены на Ubuntu
26.04. Итог и повтор root-only тестов изолированно описаны в
[протоколе регрессий](evidence/regression/debian13-ctest-summary.json).
У завершённых LDAP сценариев удалены контейнеры, сети и credential
volumes. Production DEB lifecycle и оставшиеся платформенные сборки
на момент этого отчёта выполняются.
