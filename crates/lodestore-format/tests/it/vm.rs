use lodestore_format::vm::VmMode;

#[test]
fn vm_mode_strings() {
    for mode in VmMode::ALL {
        assert_eq!(VmMode::parse(mode.as_str()), Some(mode));
    }
    assert_eq!(VmMode::parse("Stop"), None);
    assert_eq!(VmMode::parse("suspend"), None);
}
