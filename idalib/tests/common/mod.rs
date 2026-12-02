use std::ops::Deref;
use std::path::{Path, PathBuf};

use anyhow::Context;
use idalib::IDB;
use tempfile::TempDir;

pub const SAMPLE_DLL: &str = "sample.dll";

/// A database opened on a copy of a sample, because IDA writes its database files next to the
/// input.
pub struct Opened {
    // fields drop in order, so the database closes before its directory is removed
    idb: IDB,
    _dir: TempDir,
}

impl Deref for Opened {
    type Target = IDB;

    fn deref(&self) -> &IDB {
        &self.idb
    }
}

pub fn open(sample: &str) -> anyhow::Result<Opened> {
    let dir = TempDir::new()?;
    let dst = dir.path().join(sample);
    std::fs::copy(sample_path(sample), &dst)
        .with_context(|| format!("cannot copy sample: {sample}"))?;
    let idb = IDB::open(&dst)?;
    Ok(Opened { idb, _dir: dir })
}

fn sample_path(sample: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests")
        .join(sample)
}
