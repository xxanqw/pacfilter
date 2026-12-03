# Maintainer: pacfilter contributors
pkgname=pacfilter
pkgver=0.1.0
pkgrel=1
pkgdesc='Filtered repository proxy for the Arch Linux package manager'
arch=('x86_64' 'aarch64')
url='https://github.com/xxanqw/pacfilter'
license=('MIT')
depends=('glibc' 'gcc-libs' 'ca-certificates' 'xz')
makedepends=('cargo' 'pkgconf')
options=('!lto')
optdepends=('gnupg: sign generated databases and verify upstream database signatures')
backup=('etc/pacfilter/config.toml')
source=("$pkgname-$pkgver.tar.gz::$url/archive/refs/tags/v$pkgver.tar.gz")
sha256sums=('SKIP')

prepare() {
    cd "$pkgname-$pkgver"
    cargo fetch --locked --target "$(rustc -vV | sed -n 's/^host: //p')"
}

build() {
    cd "$pkgname-$pkgver"
    cargo build --frozen --release
}

check() {
    cd "$pkgname-$pkgver"
    cargo test --frozen
}

package() {
    cd "$pkgname-$pkgver"
    install -Dm755 target/release/pacfilter "$pkgdir/usr/bin/pacfilter"
    install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
    install -Dm644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
    install -Dm644 examples/config.toml "$pkgdir/etc/pacfilter/config.toml"
    install -Dm644 examples/cachyos-eac.toml "$pkgdir/usr/share/doc/$pkgname/cachyos-eac.toml"
    install -Dm644 packaging/pacfilter.service "$pkgdir/usr/lib/systemd/system/pacfilter.service"
    install -Dm644 packaging/pacfilter.sysusers "$pkgdir/usr/lib/sysusers.d/pacfilter.conf"
}
