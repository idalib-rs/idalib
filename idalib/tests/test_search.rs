mod common;

use idalib::IDB;

// tests/sample.dll, built from tests/sample_dll.c:
//
// .text:10001000 89 C8                   mov     eax, ecx
// .text:10001002 8B 4C 24 04             mov     ecx, [esp+arg_0]
// .text:10001006 8A 11                   mov     dl, [ecx]
// .text:10001008 88 10                   mov     [eax], dl
// .text:1000100A C2 04 00                retn    4

fn test_find_text(idb: &IDB) {
    assert_eq!(idb.find_text(0x10001000, "mov"), Some(0x10001000));
    assert_eq!(idb.find_text(0x10001000, "eax"), Some(0x10001000));
    assert_eq!(idb.find_text(0x10001000, "foo"), None);
}

fn test_find_imm(idb: &IDB) {
    assert_eq!(idb.find_imm(0x10001000, 0x4), Some(0x10001002));
    assert_eq!(idb.find_imm(0x10001000, 0x99999), None);
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_find_text(&idb);
    test_find_imm(&idb);
    Ok(())
}
