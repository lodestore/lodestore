//! Proxmox VE virtual machine snapshots (ADR 0009): one disk image per disk
//! below `/disks`, the VM configuration below `/config`, the snapshot metadata
//! and the consumer record that binds the next increment to this snapshot.
//!
//! The layout is a one-way decision: `vm-binding-vectors.json` freezes it, and
//! a change needs a new ADR. Everything read from a snapshot is untrusted.

/// The mode vzdump applied to the virtual machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmMode {
    Snapshot,
    Stop,
}

impl VmMode {
    pub const ALL: [VmMode; 2] = [VmMode::Snapshot, VmMode::Stop];

    pub fn as_str(self) -> &'static str {
        match self {
            VmMode::Snapshot => "snapshot",
            VmMode::Stop => "stop",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        VmMode::ALL.into_iter().find(|m| m.as_str() == text)
    }
}
