use std::{
    collections::{BTreeMap, HashSet},
    io::{self, Read, Write},
};

use anyhow::{Context, Result, bail, ensure};
use flate2::{Compression, read::MultiGzDecoder, write::GzEncoder};
use tar::{Archive, Builder, EntryType, Header};

use crate::config::safe_component;

use super::metadata::{Members, Package};

const MAX_MEMBER: u64 = 32 * 1024 * 1024;
const MAX_ENTRIES: usize = 300_000;
const MAX_RETAINED_METADATA: u64 = 128 * 1024 * 1024;

pub fn read(data: &[u8], limit: u64, only: Option<&HashSet<String>>) -> Result<Vec<Package>> {
    let reader: Box<dyn Read> = if data.starts_with(&[0x1f, 0x8b]) {
        Box::new(MultiGzDecoder::new(data))
    } else if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let mut decoder = zstd::stream::read::Decoder::new(data)?;
        decoder.window_log_max(27)?;
        Box::new(decoder)
    } else if data.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        let stream = xz2::stream::Stream::new_stream_decoder(128 * 1024 * 1024, 0)?;
        Box::new(xz2::read::XzDecoder::new_stream(data, stream))
    } else if data.get(257..262) == Some(b"ustar")
        || data.get(..512).is_some_and(|b| b.iter().all(|&x| x == 0))
    {
        Box::new(data)
    } else {
        bail!("unsupported repository archive compression");
    };
    let mut archive = Archive::new(Limited {
        reader,
        left: limit,
    });
    let mut packages: BTreeMap<String, Members> = BTreeMap::new();
    let mut paths = HashSet::new();
    let mut retained_metadata = 0;
    for (number, entry) in archive.entries()?.enumerate() {
        ensure!(
            number < MAX_ENTRIES,
            "repository has too many archive entries"
        );
        let mut entry = entry.context("read archive entry")?;
        let path = entry.path_bytes();
        let path = std::str::from_utf8(&path).context("non-UTF-8 archive path")?;
        let path = path.strip_prefix("./").unwrap_or(path);
        let kind = entry.header().entry_type();
        if kind == EntryType::Directory {
            let directory = path.strip_suffix('/').unwrap_or(path);
            ensure!(
                (directory.is_empty() || safe_component(directory)) && entry.size() == 0,
                "invalid archive directory {path:?}"
            );
            continue;
        }
        let (directory, field) = path
            .split_once('/')
            .context("expected package directory and metadata filename")?;
        ensure!(
            kind == EntryType::Regular
                && safe_component(directory)
                && matches!(field, "desc" | "depends" | "files"),
            "invalid archive entry {path:?}"
        );
        if only.is_some_and(|selected| !selected.contains(directory)) {
            continue;
        }
        ensure!(
            entry.size() <= MAX_MEMBER,
            "oversized archive entry {path:?}"
        );
        retained_metadata += entry.size();
        ensure!(
            retained_metadata <= MAX_RETAINED_METADATA,
            "repository has too much selected metadata"
        );
        ensure!(
            paths.insert(path.to_owned()),
            "duplicate archive entry {path}"
        );
        let directory = directory.to_owned();
        let field = field.to_owned();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        packages.entry(directory).or_default().insert(field, bytes);
    }
    // Drain the decompressor to check its integrity and enforce the total output limit.
    io::copy(&mut archive.into_inner(), &mut io::sink())
        .context("finish reading repository archive")?;
    packages
        .into_iter()
        .map(|(directory, members)| {
            ensure!(members.contains_key("desc"), "missing desc for {directory}");
            Package::parse(directory.clone(), members)
                .with_context(|| format!("parse metadata for {directory}"))
        })
        .collect()
}

pub fn write(
    writer: impl Write,
    packages: impl IntoIterator<Item = impl AsRef<Package>>,
    with_files: bool,
) -> Result<()> {
    let encoder = GzEncoder::new(writer, Compression::default());
    let mut tar = Builder::new(encoder);
    for package in packages {
        let package = package.as_ref();
        for (field, bytes) in &package.members {
            if field == "files" && !with_files {
                continue;
            }
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(bytes.len().try_into()?);
            tar.append_data(
                &mut header,
                format!("{}/{field}", package.directory),
                bytes.as_slice(),
            )?;
        }
    }
    tar.into_inner()?.finish()?;
    Ok(())
}

impl AsRef<Package> for Package {
    fn as_ref(&self) -> &Package {
        self
    }
}

struct Limited<R> {
    reader: R,
    left: u64,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 && !buf.is_empty() {
            let read = self.reader.read(&mut buf[..1])?;
            ensure_eof(read)?;
            return Ok(0);
        }
        let available = (buf.len() as u64).min(self.left) as usize;
        let size = self.reader.read(&mut buf[..available])?;
        self.left -= size as u64;
        Ok(size)
    }
}

fn ensure_eof(read: usize) -> io::Result<()> {
    if read != 0 {
        return Err(io::Error::other(
            "repository exceeds uncompressed size limit",
        ));
    }
    Ok(())
}
