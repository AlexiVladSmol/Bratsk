# Проверка GUI Linux: GNOME/KDE, X11/Wayland

Сценарий `scripts/test-desktop-linux.sh` проверяет установленный релизный архив
в настоящих GNOME Shell и KDE Plasma. Он запускает приложение через
GIO DesktopAppInfo, управляет виджетами через AT-SPI, а клавиатурой — через
XTest. Для Wayland XTest управляет внешним окном вложенного композитора;
сам Bratsk запускается без DISPLAY, без XWayland.

## Результат 7 ноября 2026

[Отчёт JSON с версиями пакетов и SHA-256 проверенного архива](gui-validation-2026-11-07.json).

| Рабочий стол | X11 | Нативный Wayland |
|---|---|---|
| GNOME Shell / Mutter 48.7 | Все сценарии прошли | Все сценарии прошли |
| KDE Plasma / KWin 6.3.6 | Все сценарии прошли | Все сценарии прошли |

Использованы KConfig 6.13.0 и GNOME Keyring 48.0. Ширина поля при проверке
масштаба менялась с 280 до 336 пикселей, затем возвращалась к исходной.
Форматирование, clippy с запретом предупреждений, 66 тестов workspace
и 17 Python-тестов также прошли. Интеграционный тест Secret Service,
помеченный ignored в обычном cargo test, отдельно в этот прогон не запускался;
здесь сохранение/чтение пароля проверяются через GUI.

GNOME Wayland пишет предупреждение arboard о неподдерживаемом data-control
и недоступном X11. При этом обмен через smithay-clipboard работает:
внешние wl-copy/wl-paste успешно прошли проверку в обе стороны.

## Что проверяется

- Ввод адреса, порта, логина и пароля; сохранение профиля с кириллическим именем.
- Вставка из внешнего буфера обмена и копирование обратно: xclip в X11,
  wl-copy/wl-paste в Wayland.
- Увеличение интерфейса клавиатурой (100 → 120%) и возврат к исходному масштабу.
- Выбор системного режима, запуск, изменение настроек GNOME/KDE.
- HTTP и SOCKS5 через локальный Bratsk и настоящий Squid с Basic-аутентификацией.
  HTTP-сервер, Squid и клиент используют только loopback внутри контейнера.
- Остановка с восстановлением исходных параметров прокси и удалением журнала.
- Закрытие окна, новый процесс, загрузка профиля и пароля из Secret Service,
  повторная передача трафика.
- Закрытие активного клиента через Alt+F4 с восстановлением системных настроек.
- Для Wayland: app_id и фактически отрисованный кадр по протоколу,
  отсутствие процесса XWayland.

До исправления у eframe были отключены default features и не включён `clipboard`:
работал только внутренний буфер, обмен с другими приложениями не проходил.
Теперь эта возможность включена явно; сценарий проверяет оба направления обмена.

## Воспроизведение

Нужны Docker, собранный Linux-архив и отдельный **одноразовый контейнер**.
Сценарий завершает все процессы тестового пользователя `gui` между сеансами,
поэтому запуск на рабочей системе запрещён проверками в скрипте.
Контейнер не требует `--privileged`, дополнительных capabilities или host network.

```sh
bash scripts/package-linux.sh
docker run -d --name bratsk-gui-test --init --shm-size=1g \
  -v "$PWD:/src:ro" debian:13-slim sleep infinity
docker exec bratsk-gui-test apt-get update
docker exec bratsk-gui-test apt-get install -y --no-install-recommends \
  gnome-shell gnome-keyring gnome-settings-daemon dbus-x11 dconf-cli \
  gsettings-desktop-schemas plasma-desktop plasma-workspace kwin-wayland \
  kwin-x11 kglobalacceld libkf6config-bin systemd \
  xvfb xauth xdotool x11-utils xclip wl-clipboard imagemagick \
  python3 python3-gi python3-pyatspi at-spi2-core fonts-dejavu \
  libgl1-mesa-dri libegl-mesa0 desktop-file-utils squid curl openssl
docker exec -e BRATSK_GUI_TEST_ISOLATED=1 bratsk-gui-test \
  bash /src/scripts/test-desktop-linux.sh \
  /src/target/dist/bratsk-v0.1.0-linux-x86_64.tar.gz /results
mkdir -p target/gui-validation
docker cp bratsk-gui-test:/results/. target/gui-validation/
docker rm -f bratsk-gui-test
```

В среде с HTTPS-прокси сохраните её настройки Docker. При необходимости добавьте
read-only mount предоставленного CA bundle в контейнер и передайте apt параметр
`-o Acquire::https::CaInfo=/run/ca-bundle.pem`; проверку TLS не отключайте.
После установки пакетов сценарий не требует интернета.

После пути результатов можно указать отдельные случаи:
`gnome-x11 gnome-wayland kde-x11 kde-wayland`. Для повторного запуска используйте
новый каталог результатов. Скрипт создаёт отдельные XDG-каталоги и D-Bus-сеанс
для каждого случая, запускает systemd-logind без загрузки systemd как PID 1.
KWin Wayland копируется без файловой capability CAP_SYS_NICE и использует обычный
приоритет. В KDE/X11 отдельно запускается kglobalacceld для Alt+F4.

В каталоге результатов остаются SHA-256 архива, версии пакетов, JSON с результатами,
снимки экрана и ограниченные логи. Тестовый keyring и копии бинарных файлов
не экспортируются. При ошибке сохраняются доступные диагностические артефакты.
Все пароли в сценарии — фиксированные тестовые значения.

## Границы проверки

Используются Debian 13, Xvfb и программный OpenGL (llvmpipe); Wayland-композиторы
работают вложенно. Это проверяет реальный клиентский Wayland, ввод и протокол
буфера обмена, но не аппаратный GPU, физические мониторы, HiDPI или дробный
масштаб композитора. Масштаб 120% в сценарии — масштаб приложения.
Дробный масштаб композитора и два виртуальных экрана проверены отдельным
сценарием `kde-wayland-scaling`:
[результаты и воспроизведение](display-validation-linux.md).

Во всех четырёх сеансах Secret Service предоставляет GNOME Keyring.
Совместимость KWallet [проверена отдельно](kwallet-validation-linux.md). Запуск через GIO проверяет
установленную desktop-запись; навигация по меню рабочего стола не автоматизирована.
curl использует явный адрес локального прокси; выбор прокси приложениями GIO/KIO
проверяется отдельными `test-gnome-proxy.sh` и `test-kde-proxy.sh`.

Эти изменения готовятся после v0.1.0; наличие локального архива не означает
публикацию нового GitHub Release.
