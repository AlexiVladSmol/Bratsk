#!/usr/bin/env bash
# Сквозная проверка bratsk-cli на настоящих серверах:
#   Squid (HTTP, Basic-аутентификация), Dante (SOCKS5, логин/пароль),
#   stunnel перед ними (HTTP+TLS, SOCKS5+TLS).
# Требования (проверено на Ubuntu 24.04, запуск от root в одноразовой среде):
#   apt-get install squid dante-server stunnel4 apache2-utils openssl
# Использование: scripts/e2e-linux.sh [рабочий_каталог]
# BRATSK_BIN=/absolute/path/bratsk-cli — проверить готовый бинарник без сборки.
# Без BRATSK_BIN под root сборка выполняется от SUDO_USER, а не от root.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${1:-$(mktemp -d)}"
mkdir -p "$WORK"
BIN="${BRATSK_BIN:-$ROOT/target/debug/bratsk-cli}"
USER_NAME=bratsk
USER_PASS='Br@tsk-2026'

PIDS=()
SQ=""
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  # squid/danted порождают дочерние процессы, squid ещё и ждёт shutdown_lifetime —
  # добиваем по командной строке.
  pkill -9 -f "squid -N -f /tmp/bratsk-squid" 2>/dev/null || true
  pkill -f "danted -f $WORK/danted.conf" 2>/dev/null || true
  pkill -f "stunnel $WORK/stunnel.conf" 2>/dev/null || true
  [[ -n "$SQ" ]] && rm -rf "$SQ"
  return 0
}
trap cleanup EXIT
for port in 13128 13129 11080 11443 18000 18080; do
  if (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null; then
    echo "порт $port уже занят — остановите предыдущий запуск"; exit 2
  fi
done

build_cli() {
  echo "== сборка"
  if [[ "$(id -u)" -ne 0 ]]; then
    (cd "$ROOT" && cargo build --locked -q -p bratsk-cli)
    return
  fi
  if [[ -z "${SUDO_USER:-}" || "${SUDO_USER}" == "root" ]]; then
    echo "запуск под root без SUDO_USER: соберите bratsk-cli от пользователя" >&2
    echo "и передайте его через BRATSK_BIN=/путь/к/bratsk-cli" >&2
    exit 2
  fi
  local user_home
  user_home="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  if [[ -z "$user_home" ]]; then
    echo "не удалось определить домашний каталог $SUDO_USER: задайте BRATSK_BIN" >&2
    exit 2
  fi
  echo "   от пользователя $SUDO_USER"
  sudo -u "$SUDO_USER" env HOME="$user_home" \
    PATH="$user_home/.cargo/bin:/usr/local/bin:/usr/bin:/bin" \
    bash -c 'cd "$1" && cargo build --locked -q -p bratsk-cli' _ "$ROOT"
}

if [[ -z "${BRATSK_BIN:-}" ]]; then
  build_cli
fi
[[ -x "$BIN" ]] || {
  echo "нет исполняемого файла: $BIN" >&2
  echo "соберите его от пользователя или задайте BRATSK_BIN=/путь/к/bratsk-cli" >&2
  exit 2
}

echo "== целевой HTTP-сервер :18000 (IPv4 и IPv6: localhost может разрешаться в ::1)"
mkdir -p "$WORK/www" && echo "hello-from-target" > "$WORK/www/index.html"
BIND=127.0.0.1
python3 -c 'import socket; socket.socket(socket.AF_INET6).bind(("::1", 0))' 2>/dev/null && BIND=::
python3 -m http.server 18000 --bind "$BIND" --directory "$WORK/www" >"$WORK/www.log" 2>&1 &
PIDS+=($!)

echo "== Squid :13128 (Basic auth)"
# Squid сбрасывает права до пользователя proxy — ему нужен свой доступный каталог.
SQ="$(mktemp -d /tmp/bratsk-squid.XXXXXX)"
htpasswd -bc "$SQ/squid.passwd" "$USER_NAME" "$USER_PASS" 2>/dev/null
chown -R proxy "$SQ" 2>/dev/null || chmod 777 "$SQ"
cat >"$WORK/squid.conf" <<CONF
http_port 127.0.0.1:13128
pid_filename $SQ/squid.pid
shutdown_lifetime 1 seconds
cache deny all
access_log stdio:$SQ/access.log
cache_log $SQ/cache.log
auth_param basic program /usr/lib/squid/basic_ncsa_auth $SQ/squid.passwd
auth_param basic realm Bratsk test
acl authed proxy_auth REQUIRED
# Важно для «всего TCP»: по умолчанию Squid пускает CONNECT только на 443.
acl SSL_ports port 443 18000
acl CONNECT method CONNECT
http_access deny CONNECT !SSL_ports
http_access allow authed
http_access deny all
CONF
cp "$WORK/squid.conf" "$SQ/" && squid -N -f "$SQ/squid.conf" >"$WORK/squid.out" 2>&1 &
PIDS+=($!)

echo "== Dante :11080 (SOCKS5, системный пользователь $USER_NAME)"
id "$USER_NAME" >/dev/null 2>&1 || useradd -M -s /usr/sbin/nologin "$USER_NAME"
echo "$USER_NAME:$USER_PASS" | chpasswd
cat >"$WORK/danted.conf" <<CONF
logoutput: $WORK/danted.log
internal: 127.0.0.1 port = 11080
external: 127.0.0.1
socksmethod: username
user.privileged: root
user.unprivileged: nobody
client pass { from: 127.0.0.0/8 to: 0.0.0.0/0 }
socks pass {
  from: 127.0.0.0/8 to: 0.0.0.0/0
  command: connect
  log: connect
}
CONF
danted -f "$WORK/danted.conf" -p "$WORK/danted.pid" >"$WORK/danted.out" 2>&1 &
PIDS+=($!)

echo "== stunnel: :13129 → Squid, :11443 → Dante (самоподписанный сертификат для localhost)"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Bratsk Test CA" \
  -keyout "$WORK/ca.key" -out "$WORK/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" \
  -keyout "$WORK/tls.key" -out "$WORK/tls.csr" 2>/dev/null
printf "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n" >"$WORK/ext.cnf"
openssl x509 -req -in "$WORK/tls.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" -CAcreateserial \
  -days 2 -extfile "$WORK/ext.cnf" -out "$WORK/tls.crt" 2>/dev/null
cat >"$WORK/stunnel.conf" <<CONF
foreground = yes
pid =
output = $WORK/stunnel.log
[squid-tls]
accept = 127.0.0.1:13129
connect = 127.0.0.1:13128
cert = $WORK/tls.crt
key = $WORK/tls.key
[dante-tls]
accept = 127.0.0.1:11443
connect = 127.0.0.1:11080
cert = $WORK/tls.crt
key = $WORK/tls.key
CONF
stunnel "$WORK/stunnel.conf" >"$WORK/stunnel.out" 2>&1 &
PIDS+=($!)

cat >"$WORK/bratsk.toml" <<CONF
[listen]
addr = "127.0.0.1:18080"
profile = "squid"

[[profiles]]
name = "squid"
kind = "http"
host = "127.0.0.1"
port = 13128
username = "$USER_NAME"
password = "$USER_PASS"

[[profiles]]
name = "squid-tls"
kind = "http"
host = "127.0.0.1"
port = 13129
username = "$USER_NAME"
password = "$USER_PASS"
tls = true
tls_server_name = "localhost"
tls_ca_file = "$WORK/ca.crt"

[[profiles]]
name = "dante"
kind = "socks5"
host = "127.0.0.1"
port = 11080
username = "$USER_NAME"
password = "$USER_PASS"

[[profiles]]
name = "dante-tls"
kind = "socks5"
host = "127.0.0.1"
port = 11443
username = "$USER_NAME"
password = "$USER_PASS"
tls = true
tls_server_name = "localhost"
tls_ca_file = "$WORK/ca.crt"

[[profiles]]
name = "squid-badpass"
kind = "http"
host = "127.0.0.1"
port = 13128
username = "$USER_NAME"
password = "wrong"
CONF

sleep 3
FAIL=0
CURL=(env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy \
      -u NO_PROXY -u no_proxy curl -s --max-time 5 --noproxy "")
ok()   { echo "  [OK]   $*"; }
bad()  { echo "  [FAIL] $*"; FAIL=1; }

echo "== check: профили → 127.0.0.1:18000"
for P in squid squid-tls dante dante-tls; do
  if OUT=$("$BIN" check -c "$WORK/bratsk.toml" -p $P -t 127.0.0.1:18000 2>/dev/null); then ok "$OUT"; else bad "$OUT"; fi
done
OUT=$("$BIN" check -c "$WORK/bratsk.toml" -p squid-badpass -t 127.0.0.1:18000 2>/dev/null || true)
[[ "$OUT" == *407* ]] && ok "неверный пароль распознан: $OUT" || bad "ожидали 407: $OUT"

echo "== check: CONNECT на запрещённый порт 22 через Squid"
OUT=$("$BIN" check -c "$WORK/bratsk.toml" -p squid -t 127.0.0.1:22 2>/dev/null || true)
[[ "$OUT" == *403* ]] && ok "$OUT" || bad "ожидали 403: $OUT"

for P in squid squid-tls dante dante-tls; do
  RUST_LOG=debug "$BIN" run -c "$WORK/bratsk.toml" -p "$P" >"$WORK/bratsk-$P.log" 2>&1 &
  BP=$!
  sleep 1
  R1=$("${CURL[@]}" -x http://127.0.0.1:18080 http://127.0.0.1:18000/ || true)
  R2=$("${CURL[@]}" -p -x http://127.0.0.1:18080 http://127.0.0.1:18000/ || true)
  R3=$("${CURL[@]}" --socks5-hostname 127.0.0.1:18080 http://localhost:18000/ || true)
  [[ "$R1" == hello-from-target ]] && ok "$P: curl HTTP-прокси (GET)"     || bad "$P: GET → '$R1'"
  [[ "$R2" == hello-from-target ]] && ok "$P: curl HTTP-прокси (CONNECT)" || bad "$P: CONNECT → '$R2'"
  [[ "$R3" == hello-from-target ]] && ok "$P: curl SOCKS5"                || bad "$P: SOCKS5 → '$R3'"
  if [[ "$R1$R2$R3" != hello-from-targethello-from-targethello-from-target ]]; then
    echo "  --- лог bratsk ($P):"; sed 's/^/    /' "$WORK/bratsk-$P.log" | tail -15
    [[ -n "$SQ" ]] && { echo "  --- access.log Squid:"; tail -5 "$SQ/access.log" | sed 's/^/    /'; }
  fi
  kill -INT $BP; wait $BP 2>/dev/null || true
done

echo "== Squid access.log: запросы шли от пользователя $USER_NAME"
cp "$SQ"/*.log "$WORK/" 2>/dev/null || true
chmod -R a+rX "$WORK" 2>/dev/null || true
N=$(grep -c " $USER_NAME " "$SQ/access.log" || true)
[[ "$N" -ge 6 ]] && ok "в access.log Squid $N записей от $USER_NAME" || bad "в access.log Squid только $N записей"
N=$(grep -c "pass(1): tcp/connect.*username%$USER_NAME" "$WORK/danted.log" || true)
[[ "$N" -ge 6 ]] && ok "в логе Dante $N разрешённых CONNECT" || bad "в логе Dante только $N CONNECT"

echo "== логи: $WORK"
[[ $FAIL == 0 ]] && echo "ИТОГ: всё прошло" || echo "ИТОГ: есть ошибки"
exit $FAIL
