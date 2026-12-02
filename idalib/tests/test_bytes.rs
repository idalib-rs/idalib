mod common;

use idalib::IDB;

// tests/sample.dll, built from tests/sample_dll.c:
//
// .text:10001000 89 C8                   mov     eax, ecx
// .text:10001002 8B 4C 24 04             mov     ecx, [esp+arg_0]
// .text:10001006 8A 11                   mov     dl, [ecx]
// .text:10001008 88 10                   mov     [eax], dl
// .text:1000100A C2 04 00                retn    4
// .text:10001020 A0 00 30 00 10          mov     al, byte_10003000

fn test_get_bytes(idb: &IDB) {
    assert_eq!(idb.get_byte(0x10001000), 0x89);
    assert_eq!(idb.get_byte(0x10001001), 0xC8);
    assert_eq!(idb.get_word(0x10001000), 0xC889);
    assert_eq!(idb.get_dword(0x10001000), 0x4C8BC889);
    assert_eq!(idb.get_qword(0x10001000), 0x118A04244C8BC889);
    assert_eq!(idb.get_bytes(0x10001000, 2), [0x89, 0xC8]);
}

fn test_is_off(idb: &IDB) {
    let flags = idb.flags_at(0x10001000);
    assert!(!flags.is_off(0));
    assert!(!flags.is_off(1));

    let flags = idb.flags_at(0x10001020);
    assert!(!flags.is_off(0));
    assert!(flags.is_off(1));
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_get_bytes(&idb);
    test_is_off(&idb);
    Ok(())
}
