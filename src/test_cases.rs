use std::{cmp::Ordering, collections::BTreeMap, io::Write};

use crate::{
    config::Config,
    repository::{
        database, filter,
        metadata::Package,
        snapshot::{State, Store},
    },
    validation::versions::{Version, compare},
};

fn package(directory: &str, name: &str, version: &str, extra: &str) -> Package {
    let desc = format!(
        "%NAME%\n{name}\n\n%VERSION%\n{version}\n\n%FILENAME%\n{name}-{version}-any.pkg.tar.zst\n\n%ARCH%\nany\n\n%SHA256SUM%\n{}\n\n%CSIZE%\n1\n\n{extra}",
        "b".repeat(64)
    );
    Package::parse(
        directory.into(),
        BTreeMap::from([
            ("desc".into(), desc.into_bytes()),
            ("files".into(), b"%FILES%\nusr/share/a:b\n\n".to_vec()),
        ]),
    )
    .unwrap()
}

fn config() -> Config {
    toml::from_str(
        r#"
        [validation]
        external = ["*"]
        [[source]]
        name = "first"
        url = "https://example.test/"
        priority = 10
        allow = ["linux-*", "nvidia-utils"]
        deny = ["linux-debug"]
        [[source]]
        name = "second"
        url = "https://example.test/"
        allow = ["nvidia-utils"]
    "#,
    )
    .unwrap()
}

#[test]
fn archive_round_trip_preserves_metadata_in_each_format() {
    let initial = package(
        "different-directory-1-1",
        "linux-eac",
        "1:2.0-1",
        "%PGPSIG%\nbase64-sig\n\n%OPTDEPENDS%\nopencl-nvidia: OpenCL support\n\n%UNKNOWN%\nkeep this verbatim\n\n",
    );
    let mut gzip = Vec::new();
    database::write(&mut gzip, [&initial], true).unwrap();
    let mut raw = Vec::new();
    std::io::copy(&mut flate2::read::GzDecoder::new(gzip.as_slice()), &mut raw).unwrap();
    let zstd = zstd::stream::encode_all(raw.as_slice(), 1).unwrap();
    let mut xz = xz2::write::XzEncoder::new(Vec::new(), 3);
    xz.write_all(&raw).unwrap();
    for bytes in [gzip, raw, zstd, xz.finish().unwrap()] {
        let parsed = database::read(&bytes, 16_384, None).unwrap();
        assert_eq!(parsed[0].members, initial.members);
        assert_eq!(parsed[0].name, "linux-eac");
        assert_eq!(parsed[0].directory, "different-directory-1-1");
    }
    let mut db = Vec::new();
    database::write(&mut db, [&initial], false).unwrap();
    assert_eq!(
        database::read(&db, 16_384, None).unwrap()[0].members.len(),
        1
    );
    assert!(database::read(&db, 256, None).is_err());
}

#[test]
fn malicious_archive_members_are_rejected() {
    for (name, entry_type) in [
        ("aaa/../../desc", tar::EntryType::Regular),
        ("/package/desc", tar::EntryType::Regular),
        ("a/desc", tar::EntryType::Symlink),
        ("a/desc", tar::EntryType::Link),
    ] {
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        header.set_size(0);
        header.set_entry_type(entry_type);
        header.set_cksum();
        tar.append(&header, std::io::empty()).unwrap();
        assert!(database::read(&tar.into_inner().unwrap(), 16_384, None).is_err());
    }
}

#[test]
fn filter_resolves_priority_and_checks_exact_kernel_dependency() {
    let config = config();
    for (higher, accepted) in [("620.85.02-3", true), ("620.73.04-1", false)] {
        let mut available = filter::candidates(
            &config.sources[0],
            0,
            vec![
                package(
                    "opaque-1-1",
                    "linux-eac",
                    "7.4-2",
                    "%DEPENDS%\nnvidia-utils=620.85.02\nglibc\n\n",
                ),
                package("linux-debug-1-1", "linux-debug", "1-1", ""),
                package("nvidia-utils-current", "nvidia-utils", higher, ""),
            ],
            false,
        )
        .unwrap();
        available.extend(
            filter::candidates(
                &config.sources[1],
                1,
                vec![package(
                    "nvidia-utils-fallback",
                    "nvidia-utils",
                    "620.85.02-9",
                    "",
                )],
                false,
            )
            .unwrap(),
        );
        let selected = filter::select(&config, available);
        assert_eq!(selected.is_ok(), accepted);
        if accepted {
            let selected = selected.unwrap();
            assert_eq!(selected.len(), 2);
            assert_eq!(selected[0].package.name, "linux-eac");
            assert_eq!(selected[1].source, 0);
        } else {
            assert!(selected.err().unwrap().to_string().contains("620.73.04-1"));
        }
    }
}

#[test]
fn dependencies_can_only_expand_when_enabled_and_respect_provides() {
    let mut config = config();
    config.sources.truncate(1);
    config.sources[0].allow = vec!["linux-eac".into()];
    config.validation.external.clear();
    let candidates = || {
        filter::candidates(
            &config.sources[0],
            0,
            vec![
                package(
                    "linux-eac-1-1",
                    "linux-eac",
                    "1-1",
                    "%DEPENDS%\nabi=1:1.2\n\n",
                ),
                package("shim-1-1", "shim", "1-1", "%PROVIDES%\nabi=1:1.2-5\n\n"),
            ],
            config.validation.include_dependencies,
        )
        .unwrap()
    };
    assert!(filter::select(&config, candidates()).is_err());
    config.validation.include_dependencies = true;
    filter::select(
        &config,
        filter::candidates(
            &config.sources[0],
            0,
            vec![
                package(
                    "linux-eac-1-1",
                    "linux-eac",
                    "1-1",
                    "%DEPENDS%\nabi=1:1.2\n\n",
                ),
                package("shim-1-1", "shim", "1-1", "%PROVIDES%\nabi=1:1.2-5\n\n"),
            ],
            true,
        )
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn version_comparison_matches_pacman() {
    let cases = [
        ("2:1.0-1", "1:9.0-9", Ordering::Greater),
        ("0:1.0002", "1.2", Ordering::Equal),
        ("1.5-1", "1.5", Ordering::Equal),
        ("1.5-1", "1.5-2", Ordering::Less),
        ("1.5-1.10", "1.5-1.2", Ordering::Greater),
        ("1.0rc", "1.0", Ordering::Less),
        ("1.0", "1.0.a", Ordering::Less),
        ("1.0", "1.0.", Ordering::Less),
        ("1.0.a", "1.0.1", Ordering::Less),
        ("1..0", "1.0", Ordering::Greater),
        ("1~rc", "1.rc", Ordering::Equal),
    ];
    for (left, right, order) in cases {
        let cmp = |a: &str, b: &str| {
            compare(
                &a.parse::<Version>().unwrap(),
                &b.parse::<Version>().unwrap(),
            )
        };
        assert_eq!(cmp(left, right), order, "{left} and {right}");
        assert_eq!(cmp(right, left), order.reverse(), "{right} and {left}");
    }
    if let Some(vercmp) = std::env::var_os("PACFILTER_TEST_VERCMP") {
        let versions = [
            "0:1.2", "1.2", "1.02-2", "1.2-1", "1.2-1.1", "1.2.", "1.2~rc", "1.2rc", "1+2", "1..2",
            "1a1", "2:1-1", "1.2b3", "1.2b04", "1.2...",
        ];
        for left in versions {
            for right in versions {
                let actual = compare(&left.parse().unwrap(), &right.parse().unwrap());
                let output = std::process::Command::new(&vercmp)
                    .args([left, right])
                    .output()
                    .unwrap();
                assert!(output.status.success());
                let expected = String::from_utf8_lossy(&output.stdout)
                    .trim()
                    .parse::<i8>()
                    .unwrap()
                    .cmp(&0);
                assert_eq!(actual, expected, "{left} and {right}");
            }
        }
    }
}

#[test]
fn snapshot_is_invisible_before_publication_and_sync_lock_is_exclusive() {
    let mut config = config();
    let dir = tempfile::tempdir().unwrap();
    config.sync.state_dir = dir.path().to_owned();
    let store = Store::new(&config);
    let lock = store.lock().unwrap();
    assert!(store.lock().is_err());
    let mut state = State::empty(config.server.repository.clone());
    let (staging, snapshot) = store.stage(&config, &[], BTreeMap::new()).unwrap();
    assert!(store.read().unwrap().snapshots.is_empty());
    let id = snapshot.id.clone();
    store.publish(staging, snapshot, &mut state, 3).unwrap();
    assert_eq!(Store::new(&config).read().unwrap().snapshots[0].id, id);
    drop(lock);
    assert!(store.lock().is_ok());
}
