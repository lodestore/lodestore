use lodestore_format::vm_binding::VmBitmapMode;

#[test]
fn vm_bitmap_mode_parse() {
    assert_eq!(VmBitmapMode::parse("none"), Some(VmBitmapMode::None));
    assert_eq!(VmBitmapMode::parse("new"), Some(VmBitmapMode::New));
    assert_eq!(VmBitmapMode::parse("reuse"), Some(VmBitmapMode::Reuse));
    for bad in ["New", "REUSE", " none", "reuse ", "", "use"] {
        assert_eq!(VmBitmapMode::parse(bad), None, "{bad:?}");
    }
}
