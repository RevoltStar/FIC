# Приёмка local-only password policies

| Платформа | Production build | Local History + Quality | Domain LDAP/SSSD | C2 transitions | Release |
|---|---|---|---|---|---|
| Debian 13 | В работе | PASS, реальные passwd и PAM login | PASS, реальный SSSD и StartTLS bind | PASS, production coordinator | DISABLE PASS, native DEB remove/purge в работе |
| Debian 12 | Production daemon/CLI в работе, native driver PASS | PASS, включая remember=7 и enforce_for_root | PASS, native passwd и StartTLS bind | PASS, оба варианта History | DISABLE PASS |
| Ubuntu 24.04 | Daemon/CLI в работе, native driver PASS | PASS | PASS, native passwd и StartTLS bind | PASS, оба варианта History | DISABLE PASS |
| Ubuntu 26.04 | В работе | NOT_TESTED | NOT_TESTED | NOT_TESTED | NOT_TESTED |
| ALT p11 | Target-profile regression 3/3 | Штатный local-only stack подтверждён в ALT p11 контейнере | NOT_TESTED | ALT topology прежняя | History regression PASS |

Debian 13 Podman проверен с production wiring driver, собранным на Ubuntu
для target profile Debian 13 и проверенным на ABI в контейнере. Реальные
PAM/SSSD пакеты, passwd и LDAP работали внутри изолированных контейнеров.
Для каждого сценария отдельно удалены контейнеры, network и volume.
Это не тест установки production DEB или systemd lifecycle.
[Debian 13 evidence](evidence/debian13/)

Debian 12 driver собран в Debian 12. Оба канонических History slot
прошли штатное переключение с `remember=7` и `enforce_for_root`.
[Debian 12 evidence](evidence/debian12/)

На ALT p11 подтверждено размещение `pam_passwdqc` и `pam_tcb`
в stock `system-auth-local-only` и наличие `control`. C2 hooks для
ALT не менялись. Domain password change на ALT этим прогоном не проверялась.
[ALT evidence](evidence/alt-p11/)

Ubuntu 24.04 wiring driver собран в Ubuntu 24.04. Пройдены все шесть
сценариев с реальными PAM, SSSD и LDAP. Штатный ForeignQuality stack
после DISABLE совпал с исходным. [Ubuntu 24.04 evidence](evidence/ubuntu2404/).
