Первый OFF-прогон отключил distro pwquality до запуска FIC.
Штатный Debian 13 SSSD password stack с `pam_sss.so use_authtok`
в таком состоянии не сменил доменный пароль. Текущий пароль по-прежнему
прошёл PAM login и StartTLS bind. FIC вернул ожидаемый класс None.
Повтор OFF стартовал с рабочим штатным stock pwquality. При обеих
FIC policies выключенных Local и Domain сменили пароль, а
`common-password` совпал с исходным побайтно.
