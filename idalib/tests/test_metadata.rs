mod common;

use idalib::IDB;

fn test_image_base(idb: &IDB) {
    assert_eq!(idb.image_base(), 0x10000000);
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_image_base(&idb);
    Ok(())
}
