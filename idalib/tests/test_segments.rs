mod common;

use idalib::IDB;
use idalib::segment::{SegmentPermissions, SegmentType};

fn test_segments(idb: &IDB) {
    let segments: Vec<_> = idb
        .segments()
        .map(|(_, s)| {
            (
                s.name(),
                s.start_address(),
                s.end_address(),
                s.r#type(),
                s.permissions(),
                s.bitness(),
            )
        })
        .collect();

    let r = SegmentPermissions::READ;
    let rw = SegmentPermissions::READ | SegmentPermissions::WRITE;
    let rx = SegmentPermissions::READ | SegmentPermissions::EXEC;
    let segment =
        |name: &str, start, end, ty, perms| (Some(name.to_owned()), start, end, ty, perms, 1);
    assert_eq!(
        segments,
        [
            segment(".text", 0x10001000, 0x10002000, SegmentType::CODE, rx),
            segment(".rdata", 0x10002000, 0x100020FC, SegmentType::DATA, r),
            segment(".idata", 0x100020FC, 0x10002118, SegmentType::XTRN, r),
            segment(".rdata", 0x10002118, 0x10003000, SegmentType::DATA, r),
            segment(".data", 0x10003000, 0x10004000, SegmentType::DATA, rw),
        ]
    );
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_segments(&idb);
    Ok(())
}
