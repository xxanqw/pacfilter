# pacfilter

pacfilter exposes an allowlisted subset of one or more pacman repositories through one local repository. It builds filtered `.db` and `.files` indexes, preserves the upstream package metadata, and serves the original signed packages on demand. Once configured, use `pacman -Syu` as usual.

## Quick start

Build with Rust 1.90 or later on Linux.

```sh
cargo build --locked --release
install -Dm755 target/release/pacfilter ~/.local/bin/pacfilter
pacfilter --config ./pacfilter.toml config init
```

Edit `pacfilter.toml` with your allowlist, upstreams, and an absolute `state_dir` writable by the service account. The default configuration lives at `/etc/pacfilter/config.toml` and defaults to `/var/lib/pacfilter` for state. Validate the live selection and start the proxy.

```sh
pacfilter --config ./pacfilter.toml validate
pacfilter --config ./pacfilter.toml serve
```

Add the section to `/etc/pacman.conf`. Put it above official repositories to give the selected packages priority. Keep official repositories enabled for the rest of the system, and remove direct entries for any upstream you want to filter. The section name must match `server.repository`.

```ini
[pacfilter]
SigLevel = Required DatabaseOptional
Server = http://127.0.0.1:8080
```

Then run `sudo pacman -Syu`. pacfilter leaves pacman configuration and its keyring under the administrator's control.

## Configuration

See [config.toml](examples/config.toml) for a minimal example and [cachyos-eac.toml](examples/cachyos-eac.toml) for multiple sources and version constraints.

| Setting | Behavior |
| --- | --- |
| `server.listen` | Defaults to `127.0.0.1:8080`. |
| `server.repository` | Name of the virtual pacman repository and its archive endpoints. |
| `server.delivery` | `proxy` streams packages and tries additional mirrors on upstream HTTP failures before streaming starts. `redirect` sends a 307 to the preferred mirror so pacman downloads directly. |
| `server.max_requests`, `request_timeout`, `max_package_size` | Defaults to 16 concurrent delivery requests, 5 minutes per upstream request, and a 4 GiB proxied package limit. |
| `sync.interval`, `timeout` | Defaults to a 30-minute schedule and a 60-second timeout per upstream request. |
| `sync.max_download`, `max_unpacked` | Maximum compressed and uncompressed bytes per upstream database, defaulting to 64 MiB and 2 GiB. Upstream indexes support gzip, zstd, xz, and uncompressed tar. |
| `sync.keep_last_good`, `retain_snapshots` | Defaults to serving the last valid snapshot on sync failure. Keeps the latest three generations by default. |
| `cache.enabled`, `max_size` | Optional proxy-mode disk cache for full package GETs. Defaults to off and 2 GiB. Successful fills are checked against the published SHA-256 and size. |
| `source.name`, `url`, `mirrors` | The upstream repository name and one or more base URLs. The base URL serves names such as `extra.db` and `extra.files`. The optional `url` is tried before entries in `mirrors`. |
| `source.allow`, `deny` | Literal names and shell-style globs match `%NAME%`. Deny rules take precedence. Missing literal allow entries fail synchronization. |
| `source.priority` | Higher number wins when multiple sources allow the same package name. Ties follow source order. |
| `source.keyring` | Optional absolute path to a binary OpenPGP keyring of trusted upstream database signing keys. |
| `validation.external` | Dependency name globs assumed to be satisfied by other pacman repositories. `["*"]` is convenient when you keep the appropriate external repos enabled. |
| `validation.required` | Dependency name globs that must resolve within the selection even when an external rule matches. A selected package or provider is always checked locally. |
| `validation.include_dependencies` | Off by default. When enabled, resolve otherwise unsatisfied local dependencies against permitted upstream packages. Denylists and explicit selections still take precedence. |
| `validation.group` | Each group requires every named package. Set `same_version = true` to enforce equal versions. Set `ignore_pkgrel = true` to compare epoch and upstream version while letting rebuild numbers differ. |

Versioned dependencies and provided capabilities use pacman's epoch, version, and release comparison. A versioned dependency without a release matches any release of that upstream version. pacfilter rejects conflicting selections, packages replaced by other selected packages, duplicate output filenames, and inconsistent package records between `.db` and `.files`. External dependencies are assumptions about the client's configured repositories and are resolved by pacman.

Each successful synchronization swaps a durable manifest after the generated artifacts are complete. If an update fails, `/status` reports the reason and the proxy keeps its last accepted indexes by default. Recent package filenames stay routable while their package name remains in the current selection. Delivery of an older version still depends on a mirror retaining that file or on a cached copy. Upstream ETags and Last-Modified values are stored with previously downloaded indexes for conditional requests.

### CachyOS kernels and NVIDIA

The supplied example selects the regular and EAC kernels and the matching open NVIDIA modules. Keep its NVIDIA userspace packages on one compatible tier. Exact module dependencies, including the dependencies on `nvidia-utils`, must agree before the snapshot is published.

For the x86-64-v3 example, verify that your CPU supports the tier, set `Architecture = x86_64 x86_64_v3` in pacman's `[options]` section, and enable Arch's `[multilib]` if you keep the `lib32-*` packages. Use `[cachyos-filtered]` as the repository name. On systems without x86-64-v3, select compatible upstream repositories and validate the entire set before upgrading.

Install and trust the CachyOS package-signing keys using the current upstream instructions before using the repository. The `cachyos-eac-signing-key` package handles Secure Boot signing separately from pacman's OpenPGP keyring. The optional signed bootloader package tracks an exact `systemd` version. Keep it in the allowlist only if you use it, and verify that the required `systemd` release is available to pacman. [CachyOS repository and keyring instructions](https://wiki.cachyos.org/features/optimized_repos/)

## Signatures

Keep `PackageRequired` in pacman. The `Required DatabaseOptional` example requires trusted signatures for packages and permits an unsigned index. In that mode the client trusts the transport and the local proxy for repository selection and metadata, while package signatures authenticate the binaries. The proxy preserves embedded package signatures and forwards detached package signatures from the selected upstream.

To require signed indexes, add a signing section and use `SigLevel = Required` in pacman.

```toml
[signing]
homedir = "/var/lib/pacfilter/gnupg"
key = "YOUR_OPENPGP_KEY_FINGERPRINT"
```

Provision a dedicated signing key for the unprivileged service account and make it available to GnuPG without an interactive prompt. Verify its fingerprint and import and locally trust its public key in each client's pacman keyring. Keep the upstream package-signing keys trusted too. pacfilter signs each generated index independently. When this setting is disabled, both database signature endpoints return 404.

For a signed upstream, set its `keyring` path to a binary keyring exported from verified upstream keys, for example with `gpg --export <fingerprint>`. pacfilter uses `gpgv` to require and verify both index signatures for that source before using their contents. An upstream signature authenticates the upstream index. The locally generated index needs its own signature.

## Commands and monitoring

```sh
pacfilter --version
pacfilter config init
pacfilter config check
pacfilter validate --json
pacfilter sync
pacfilter status --json
pacfilter list
pacfilter serve
```

`validate` downloads and checks the live selection without publishing a snapshot. `sync` publishes once and shares a synchronization lock with the running service. `status` and `list` read persisted state and work while the service is stopped. Set a different configuration using `--config` or `PACFILTER_CONFIG` and change logging with `--log-level` or `RUST_LOG`.

`GET /health` returns 200 when a snapshot is servable, including a degraded state after a failed sync, and 503 otherwise. `GET /status` returns JSON with snapshot information, upstream errors, and UTC Unix timestamps. Package, database, and detached signature endpoints support GET and HEAD.

## Deployment

The [PKGBUILD](PKGBUILD) packages a tagged source release with a hardened systemd unit and a service account. For an unreleased checkout, build with Cargo. If installing manually for systemd, install the executable to `/usr/bin/pacfilter`, the unit to `/etc/systemd/system/pacfilter.service`, and the account definition to `/etc/sysusers.d/pacfilter.conf`. Put the edited configuration at `/etc/pacfilter/config.toml` and run the following.

```sh
sudo systemd-sysusers /etc/sysusers.d/pacfilter.conf
sudo systemctl enable --now pacfilter
journalctl -u pacfilter -f
```

Use the service account for manual synchronization against its state directory. Keep that directory private and writable by the service account.

```sh
docker build -t pacfilter .
docker run --rm -p 127.0.0.1:8080:8080 \
  -v pacfilter-state:/var/lib/pacfilter pacfilter
```

The container runs as UID 991 and its bundled example listens on all container interfaces. When mounting custom configuration, set `server.listen` to `0.0.0.0:8080` for port forwarding.

## Verification

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
docker run --rm --volume "$PWD:/work:ro" archlinux:base /bin/bash -ec '
  pacman -Syu --noconfirm --needed curl python gnupg
  /work/tests/pacman-e2e.sh /work/target/release/pacfilter
'
```

The Arch test builds and signs fixture packages, creates upstream archives with `repo-add`, and uses real pacman to synchronize both indexes, verify signatures, enforce the allowlist, install a package, and then upgrade it. It also checks that a failed upstream signature verification leaves the previous snapshot available.

MIT licensed.
