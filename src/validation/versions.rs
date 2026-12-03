use std::{cmp::Ordering, str::FromStr};

use anyhow::{Result, ensure};

#[derive(Clone, Debug)]
pub struct Version {
    epoch: String,
    upstream: String,
    release: Option<String>,
}

impl FromStr for Version {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (epoch, rest) = text.split_once(':').unwrap_or(("0", text));
        let (upstream, release) = rest
            .rsplit_once('-')
            .map_or((rest, None), |(version, release)| (version, Some(release)));
        ensure!(
            !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()),
            "invalid epoch"
        );
        ensure!(
            !upstream.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b"/\\:<>=".contains(&b))
                && release.is_none_or(|release| !release.is_empty()),
            "invalid package version {text:?}"
        );
        Ok(Self {
            epoch: epoch.to_owned(),
            upstream: upstream.to_owned(),
            release: release.map(str::to_owned),
        })
    }
}

/// Compare epochs and version components as pacman does. Dependency expressions often omit
/// pkgrel, in which case only the epoch and upstream version participate in the comparison.
pub fn compare(left: &Version, right: &Version) -> Ordering {
    compare_without_release(left, right).then_with(|| match (&left.release, &right.release) {
        (Some(left), Some(right)) => component(left, right),
        _ => Ordering::Equal,
    })
}

pub fn compare_without_release(left: &Version, right: &Version) -> Ordering {
    numbers(&left.epoch, &right.epoch).then_with(|| component(&left.upstream, &right.upstream))
}

fn numbers(left: &str, right: &str) -> Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn component(mut left: &str, mut right: &str) -> Ordering {
    while !left.is_empty() && !right.is_empty() {
        let left_run = left.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        let right_run = right.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        let separators = (left.len() - left_run.len()).cmp(&(right.len() - right_run.len()));
        left = left_run;
        right = right_run;
        if left.is_empty() || right.is_empty() {
            break;
        }
        if separators != Ordering::Equal {
            return separators;
        }
        let digits = left.as_bytes()[0].is_ascii_digit();
        if digits != right.as_bytes()[0].is_ascii_digit() {
            return digits.cmp(&right.as_bytes()[0].is_ascii_digit());
        }
        let end = |text: &str| {
            text.find(|c: char| {
                if digits {
                    !c.is_ascii_digit()
                } else {
                    !c.is_ascii_alphabetic()
                }
            })
            .unwrap_or(text.len())
        };
        let (left_head, left_rest) = left.split_at(end(left));
        let (right_head, right_rest) = right.split_at(end(right));
        let order = if digits {
            numbers(left_head, right_head)
        } else {
            left_head.cmp(right_head)
        };
        if order != Ordering::Equal {
            return order;
        }
        left = left_rest;
        right = right_rest;
    }
    let tail = |text: &str| {
        if text.is_empty() {
            1
        } else if text.as_bytes()[0].is_ascii_alphabetic() {
            0
        } else {
            2
        }
    };
    tail(left).cmp(&tail(right))
}
