#!/usr/bin/env bash
# Run as root inside a disposable Arch Linux container.
set -euo pipefail

binary="$(realpath "${1:?pass the pacfilter binary path}")"
work="$(mktemp -d)"
mirror="$work/mirror"
export GNUPGHOME="$work/signing"
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
mkdir -p "$mirror" "$work/state" "$work/root" "$work/db" "$work/cache"
install -d -m700 "$GNUPGHOME" "$work/client-keyring"
upstream_pid=
proxy_pid=
cleanup() {
    if [[ -n "$proxy_pid" ]]; then kill "$proxy_pid" 2>/dev/null || true; fi
    if [[ -n "$upstream_pid" ]]; then kill "$upstream_pid" 2>/dev/null || true; fi
    if [[ -n "$proxy_pid" ]]; then wait "$proxy_pid" 2>/dev/null || true; fi
    if [[ -n "$upstream_pid" ]]; then wait "$upstream_pid" 2>/dev/null || true; fi
    gpgconf --kill all || true
    GNUPGHOME="$work/client-keyring" gpgconf --kill all || true
    rm -rf "$work"
}
trap cleanup EXIT

gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key     'Pacfilter upstream test <upstream@example.invalid>' ed25519 sign 0
upstream_key="$(gpg --batch --with-colons --list-keys upstream@example.invalid | awk -F: '$1=="fpr" { print $10; exit }')"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key     'Pacfilter local test <local@example.invalid>' ed25519 sign 0
local_key="$(gpg --batch --with-colons --list-keys local@example.invalid | awk -F: '$1=="fpr" { print $10; exit }')"
gpg --export "$upstream_key" > "$work/upstream-keyring.gpg"
gpg --export "$upstream_key" "$local_key" > "$work/client-keyring.gpg"
pacman-key --gpgdir "$work/client-keyring" --init
pacman-key --gpgdir "$work/client-keyring" --add "$work/client-keyring.gpg"
pacman-key --gpgdir "$work/client-keyring" --lsign-key "$upstream_key" "$local_key"

package() {
    local name="$1" version="$2" tree filename
    tree="$(mktemp -d "$work/pkg.XXXXXX")"
    filename="$mirror/$name-$version-any.pkg.tar.zst"
    mkdir -p "$tree/usr/share/$name"
    cat > "$tree/.PKGINFO" <<PKGINFO
pkgname = $name
pkgbase = $name
pkgver = $version
pkgdesc = pacfilter package fixture
url = https://example.invalid/
builddate = 1700000000
packager = Pacfilter fixture
size = 32
arch = any
license = MIT
PKGINFO
    printf '%s\n' "$version" > "$tree/usr/share/$name/version.txt"
    bsdtar --zstd -cf "$filename" -C "$tree" .PKGINFO usr
    gpg --batch --local-user "$upstream_key" --detach-sign "$filename"
}

upstream_port="${PACFILTER_TEST_UPSTREAM_PORT:-18080}"
proxy_port="${PACFILTER_TEST_PROXY_PORT:-18081}"
if command -v python3 >/dev/null; then
    python3 -m http.server "$upstream_port" --bind 127.0.0.1 --directory "$mirror" &
else
    busybox httpd -f -p "127.0.0.1:$upstream_port" -h "$mirror" &
fi
upstream_pid=$!

wait_http() {
    local url="$1"
    for _ in {1..100}; do
        if curl --silent --fail --max-time 1 "$url" >/dev/null; then return; fi
        sleep 0.1
    done
    printf 'Timed out waiting for %s\n' "$url" >&2
    return 1
}

package pacfilter-allowed 1.0-1
package pacfilter-excluded 1.0-1
repo-add --sign --key "$upstream_key" --include-sigs "$mirror/upstream.db.tar.gz" "$mirror/"*.pkg.tar.zst
wait_http "http://127.0.0.1:$upstream_port/upstream.db"

cat > "$work/pacfilter.toml" <<CONFIG
[server]
listen = "127.0.0.1:$proxy_port"
repository = "filtered"

[sync]
state_dir = "$work/state"
interval = "1h"

[signing]
homedir = "$GNUPGHOME"
key = "$local_key"

[[source]]
name = "upstream"
url = "http://127.0.0.1:$upstream_port/"
allow = ["pacfilter-*"]
deny = ["pacfilter-excluded"]
keyring = "$work/upstream-keyring.gpg"
CONFIG

"$binary" --config "$work/pacfilter.toml" serve &
proxy_pid=$!
base="http://127.0.0.1:$proxy_port"
wait_http "$base/health"
curl -fsS "$base/filtered.db" > "$work/filtered.db"
curl -fsS "$base/filtered.db.sig" > "$work/filtered.db.sig"
gpgv --keyring "$work/client-keyring.gpg" "$work/filtered.db.sig" "$work/filtered.db"
curl -fsS "$base/filtered.files" > "$work/filtered.files"
curl -fsS "$base/filtered.files.sig" > "$work/filtered.files.sig"
gpgv --keyring "$work/client-keyring.gpg" "$work/filtered.files.sig" "$work/filtered.files"
package_signature="pacfilter-allowed-1.0-1-any.pkg.tar.zst.sig"
curl -fsS "$base/$package_signature" > "$work/$package_signature"
test "$(sha256sum < "$mirror/$package_signature")" = "$(sha256sum < "$work/$package_signature")"
test "$(curl -s -o /dev/null -w '%{http_code}' "$base/pacfilter-excluded-1.0-1-any.pkg.tar.zst")" = 404

cat > "$work/pacman.conf" <<CONFIG
[options]
Architecture = auto
SigLevel = Required
ParallelDownloads = 2
[filtered]
Server = $base
CONFIG

alpm() {
    pacman --config "$work/pacman.conf" --root "$work/root" --dbpath "$work/db" \
        --cachedir "$work/cache" --gpgdir "$work/client-keyring" --logfile "$work/pacman.log" --noconfirm "$@"
}
alpm -Sy
test "$(alpm -Slq filtered)" = pacfilter-allowed
if alpm -S pacfilter-excluded; then
    printf 'Excluded package was installable\n' >&2
    exit 1
fi
alpm -Fy
alpm -Flq pacfilter-allowed | grep -Fx 'usr/share/pacfilter-allowed/version.txt'
alpm -S pacfilter-allowed
test "$(cat "$work/root/usr/share/pacfilter-allowed/version.txt")" = 1.0-1

# A mirror using only Last-Modified has one-second timestamp precision.
sleep 1
package pacfilter-allowed 2.0-1
repo-add --sign --key "$upstream_key" --include-sigs "$mirror/upstream.db.tar.gz" "$mirror/pacfilter-allowed-2.0-1-any.pkg.tar.zst"
"$binary" --config "$work/pacfilter.toml" sync
for _ in {1..30}; do
    if curl -fsS "$base/pacfilter-allowed-2.0-1-any.pkg.tar.zst" >/dev/null 2>&1; then break; fi
    sleep 0.1
done
# Pacman verifies the upstream package signature and the proxy's database signature.
alpm -Syu
test "$(cat "$work/root/usr/share/pacfilter-allowed/version.txt")" = 2.0-1
curl -fsSI "$base/pacfilter-allowed-1.0-1-any.pkg.tar.zst" >/dev/null

old_etag="$(curl -fsSI "$base/filtered.db" | awk 'tolower($1)=="etag:" {print $2}' | tr -d '\r')"
printf 'untrusted signature' > "$mirror/invalid.sig"
mv -f "$mirror/invalid.sig" "$mirror/upstream.db.tar.gz.sig"
if "$binary" --config "$work/pacfilter.toml" sync; then
    printf 'Invalid signature was accepted\n' >&2
    exit 1
fi
for _ in {1..30}; do
    if [[ "$(curl -fsS "$base/health")" == degraded ]]; then break; fi
    sleep 0.1
done
test "$(curl -fsS "$base/health")" = degraded
test "$(curl -s -o /dev/null -w '%{http_code}' -H "If-None-Match: $old_etag" "$base/filtered.db")" = 304
alpm -Q pacfilter-allowed
