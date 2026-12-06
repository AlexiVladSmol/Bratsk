#!/bin/sh
set -eu
[ "${BRATSK_GUI_TEST_ISOLATED:-}" = 1 ] || exit 2
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
mkdir -p /tmp/bratsk-ui-proxy /tmp/bratsk-ui-www
printf 'bratsk-desktop-traffic-fixture\n' > /tmp/bratsk-ui-www/index.html
password_hash=$(openssl passwd -apr1 bratsk-gui-fixture)
printf 'gui:%s\n' "$password_hash" > /tmp/bratsk-ui-proxy/passwd
cat > /tmp/bratsk-ui-proxy/squid.conf <<'CONF'
http_port 127.0.0.1:13128
pid_filename /tmp/bratsk-ui-proxy/squid.pid
shutdown_lifetime 1 seconds
cache deny all
access_log stdio:/tmp/bratsk-ui-proxy/access.log
cache_log /tmp/bratsk-ui-proxy/cache.log
auth_param basic program /usr/lib/squid/basic_ncsa_auth /tmp/bratsk-ui-proxy/passwd
auth_param basic realm BratskGuiFixture
acl authed proxy_auth REQUIRED
acl test_client src 127.0.0.1/32
acl test_target dst 127.0.0.1/32
acl test_port port 18000
http_access allow test_client test_target test_port authed
http_access deny all
CONF
chown -R proxy:proxy /tmp/bratsk-ui-proxy
python3 -m http.server 18000 --bind 127.0.0.1 --directory /tmp/bratsk-ui-www >/tmp/bratsk-ui-www/server.log 2>&1 &
squid -N -f /tmp/bratsk-ui-proxy/squid.conf >/tmp/bratsk-ui-proxy/out.log 2>&1 &
wait
