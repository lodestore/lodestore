//! The decision between an incremental and a full read of a virtual machine
//! disk (ADR 0009).

/// What the Proxmox VE backup provider API reports for the bitmap of a disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmBitmapMode {
    None,
    New,
    Reuse,
}

impl VmBitmapMode {
    pub const ALL: [VmBitmapMode; 3] = [VmBitmapMode::None, VmBitmapMode::New, VmBitmapMode::Reuse];

    pub fn as_str(self) -> &'static str {
        match self {
            VmBitmapMode::None => "none",
            VmBitmapMode::New => "new",
            VmBitmapMode::Reuse => "reuse",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        VmBitmapMode::ALL.into_iter().find(|m| m.as_str() == text)
    }
}
