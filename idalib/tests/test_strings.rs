mod common;

use idalib::IDB;

// Each string includes its terminating NUL, because `StringList::get_by_index` reads the
// length that IDA reports for the string list item.

fn test_strings(idb: &IDB) {
    let strings: Vec<_> = idb.strings().iter().collect();
    assert_eq!(
        strings,
        [
            (0x10002000, "SampleMutex\0".to_owned()),
            (0x10002050, "sample.dll\0".to_owned()),
            (0x10002079, "Install\0".to_owned()),
            (0x10002086, "ServiceMain\0".to_owned()),
            (0x10002092, "KERNEL32.Sleep\0".to_owned()),
            (0x1000211A, "CloseHandle\0".to_owned()),
            (0x10002128, "CreateMutexA\0".to_owned()),
            (0x10002138, "Sleep\0".to_owned()),
            (0x1000213E, "KERNEL32.dll\0".to_owned()),
            (0x1000214B, "WS2_32.dll\0".to_owned()),
        ]
    );
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_strings(&idb);
    Ok(())
}
