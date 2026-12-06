# Настройка прокси-серверов для Bratsk

Bratsk отправляет **весь TCP-трафик** через прокси. Для HTTP-прокси это
означает метод `CONNECT` на произвольные порты — а Squid по умолчанию это
запрещает. Ниже — что нужно поменять на сервере.

## Squid (HTTP / HTTP+TLS)

### 1. Разрешить CONNECT не только на 443

В стандартном `squid.conf` есть:

```
acl SSL_ports port 443
http_access deny CONNECT !SSL_ports
```

С такими правилами SSH (22), RDP (3389), почта (25/587/993), базы данных и
т.п. получат `403 Forbidden` — Bratsk покажет в логе понятное сообщение.

Варианты (выберите политику своей организации):

```
# a) перечислить нужные порты
acl SSL_ports port 443 22 993 3389 5432

# b) разрешить CONNECT на любые порты, кроме опасных
acl Bad_CONNECT_ports port 25
http_access deny CONNECT Bad_CONNECT_ports
#  ...и убрать/закомментировать «http_access deny CONNECT !SSL_ports»
```

### 2. Аутентификация

```
auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd
auth_param basic realm Bratsk
acl authed proxy_auth REQUIRED
http_access allow authed
http_access deny all
```

Пароль создаётся командой `htpasswd -c /etc/squid/passwd ivanov`.

### 3. Шифрование (рекомендуется)

Basic-аутентификация передаёт пароль фактически открытым текстом (base64).
Включите TLS одним из способов:

* **Squid с OpenSSL** (`squid -v` содержит `--with-openssl`):
  ```
  https_port 3129 tls-cert=/etc/squid/proxy.crt tls-key=/etc/squid/proxy.key
  ```
* **stunnel перед Squid** (если Squid собран без OpenSSL, как в Ubuntu):
  ```
  [squid-tls]
  accept  = 0.0.0.0:3129
  connect = 127.0.0.1:3128
  cert = /etc/stunnel/proxy.crt
  key  = /etc/stunnel/proxy.key
  ```

В профиле Bratsk: `tls = true`, порт `3129`. Если сертификат выпущен
внутренним УЦ — укажите `tls_ca_file`. Сертификат сервера должен быть
обычным серверным (не УЦ) и содержать имя хоста в `subjectAltName`.

## Dante (SOCKS5 / SOCKS5+TLS)

SOCKS5 изначально рассчитан на произвольный TCP (а на этапе 5 — и UDP).

```
logoutput: syslog
internal: eth0 port = 1080
external: eth0
socksmethod: username          # системные пользователи (PAM/passwd)
user.privileged: root
user.unprivileged: nobody

client pass { from: 10.0.0.0/8 to: 0.0.0.0/0 }
socks pass {
  from: 10.0.0.0/8 to: 0.0.0.0/0
  command: connect udpassociate
  log: connect error
}
```

Внимание: правила Dante пишутся по одному ключу на строку — запись в одну
строку вида `socks pass { ... command: connect log: connect }` даёт ошибку
синтаксиса.

Для шифрования поставьте перед Dante stunnel так же, как для Squid, и
укажите в профиле `kind = "socks5"`, `tls = true`.

## Проверка

```
bratsk-cli check -c bratsk.toml -t ya.ru:443
bratsk-cli check -c bratsk.toml -p squid-office -t git.example.ru:22
```
