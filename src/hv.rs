#![allow(dead_code)]

#[cfg(target_os = "macos")]
#[path = "hv_macos.rs"]
mod backend;

#[cfg(target_os = "linux")]
#[path = "hv_kvm.rs"]
mod backend;

pub use backend::{Vcpu, Vm};

pub type HvReturn = i32;
pub type HvVcpu = u64;
pub type HvIpa = u64;
pub type HvMemoryFlags = u64;

pub const HV_SUCCESS: HvReturn = 0;

pub const HV_MEMORY_READ: HvMemoryFlags = 1 << 0;
pub const HV_MEMORY_WRITE: HvMemoryFlags = 1 << 1;
pub const HV_MEMORY_EXEC: HvMemoryFlags = 1 << 2;

#[derive(Debug, Clone, Copy)]
pub enum HvExit {
    Canceled,
    Exception {
        syndrome: u64,
        virtual_address: u64,
        physical_address: u64,
    },
    Mmio {
        ipa: u64,
        len: u8,
        is_write: bool,
        val: u64,
    },
    VTimerActivated,
    SystemOff,
    Unknown,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HvReg {
    X0 = 0,
    X1 = 1,
    X2 = 2,
    X3 = 3,
    X4 = 4,
    X5 = 5,
    X6 = 6,
    X7 = 7,
    X8 = 8,
    X9 = 9,
    X10 = 10,
    X11 = 11,
    X12 = 12,
    X13 = 13,
    X14 = 14,
    X15 = 15,
    X16 = 16,
    X17 = 17,
    X18 = 18,
    X19 = 19,
    X20 = 20,
    X21 = 21,
    X22 = 22,
    X23 = 23,
    X24 = 24,
    X25 = 25,
    X26 = 26,
    X27 = 27,
    X28 = 28,
    X29 = 29,
    X30 = 30,
    Pc = 31,
    Fpcr = 32,
    Fpsr = 33,
    Cpsr = 34,
}

impl HvReg {
    pub fn from_u32(v: u32) -> Option<Self> {
        Some(match v {
            0 => Self::X0,
            1 => Self::X1,
            2 => Self::X2,
            3 => Self::X3,
            4 => Self::X4,
            5 => Self::X5,
            6 => Self::X6,
            7 => Self::X7,
            8 => Self::X8,
            9 => Self::X9,
            10 => Self::X10,
            11 => Self::X11,
            12 => Self::X12,
            13 => Self::X13,
            14 => Self::X14,
            15 => Self::X15,
            16 => Self::X16,
            17 => Self::X17,
            18 => Self::X18,
            19 => Self::X19,
            20 => Self::X20,
            21 => Self::X21,
            22 => Self::X22,
            23 => Self::X23,
            24 => Self::X24,
            25 => Self::X25,
            26 => Self::X26,
            27 => Self::X27,
            28 => Self::X28,
            29 => Self::X29,
            30 => Self::X30,
            31 => Self::Pc,
            32 => Self::Fpcr,
            33 => Self::Fpsr,
            34 => Self::Cpsr,
            _ => return None,
        })
    }
}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HvSysReg {
    MidrEl1 = 0xc000,
    MpidrEl1 = 0xc005,
    SctlrEl1 = 0xc080,
    CpacrEl1 = 0xc082,
    Ttbr0El1 = 0xc100,
    Ttbr1El1 = 0xc101,
    TcrEl1 = 0xc102,
    ApiakeyloEl1 = 0xc108,
    ApiakeyhiEl1 = 0xc109,
    ApibkeyloEl1 = 0xc10a,
    ApibkeyhiEl1 = 0xc10b,
    ApdakeyloEl1 = 0xc110,
    ApdakeyhiEl1 = 0xc111,
    ApdbkeyloEl1 = 0xc112,
    ApdbkeyhiEl1 = 0xc113,
    ApgakeyloEl1 = 0xc118,
    ApgakeyhiEl1 = 0xc119,
    SpsrEl1 = 0xc200,
    ElrEl1 = 0xc201,
    SpEl0 = 0xc208,
    EsrEl1 = 0xc290,
    FarEl1 = 0xc300,
    ParEl1 = 0xc3a0,
    MairEl1 = 0xc510,
    AmairEl1 = 0xc518,
    VbarEl1 = 0xc600,
    ContextidrEl1 = 0xc681,
    TpidrEl1 = 0xc684,
    CntkctlEl1 = 0xc708,
    TpidrEl0 = 0xde82,
    TpidrroEl0 = 0xde83,
    CntvCtlEl0 = 0xdf19,
    CntvCvalEl0 = 0xdf1a,
    CntpCtlEl0 = 0xdf11,
    CntpCvalEl0 = 0xdf12,
    SpEl1 = 0xe208,
}

impl HvSysReg {
    pub fn from_u16(v: u16) -> Option<Self> {
        Some(match v {
            0xc000 => Self::MidrEl1,
            0xc005 => Self::MpidrEl1,
            0xc080 => Self::SctlrEl1,
            0xc082 => Self::CpacrEl1,
            0xc100 => Self::Ttbr0El1,
            0xc101 => Self::Ttbr1El1,
            0xc102 => Self::TcrEl1,
            0xc108 => Self::ApiakeyloEl1,
            0xc109 => Self::ApiakeyhiEl1,
            0xc10a => Self::ApibkeyloEl1,
            0xc10b => Self::ApibkeyhiEl1,
            0xc110 => Self::ApdakeyloEl1,
            0xc111 => Self::ApdakeyhiEl1,
            0xc112 => Self::ApdbkeyloEl1,
            0xc113 => Self::ApdbkeyhiEl1,
            0xc118 => Self::ApgakeyloEl1,
            0xc119 => Self::ApgakeyhiEl1,
            0xc200 => Self::SpsrEl1,
            0xc201 => Self::ElrEl1,
            0xc208 => Self::SpEl0,
            0xc290 => Self::EsrEl1,
            0xc300 => Self::FarEl1,
            0xc3a0 => Self::ParEl1,
            0xc510 => Self::MairEl1,
            0xc518 => Self::AmairEl1,
            0xc600 => Self::VbarEl1,
            0xc681 => Self::ContextidrEl1,
            0xc684 => Self::TpidrEl1,
            0xc708 => Self::CntkctlEl1,
            0xde82 => Self::TpidrEl0,
            0xde83 => Self::TpidrroEl0,
            0xdf19 => Self::CntvCtlEl0,
            0xdf1a => Self::CntvCvalEl0,
            0xdf11 => Self::CntpCtlEl0,
            0xdf12 => Self::CntpCvalEl0,
            0xe208 => Self::SpEl1,
            _ => return None,
        })
    }
}

pub const SNAPSHOT_SYS_REGS: &[HvSysReg] = &[
    HvSysReg::MpidrEl1,
    HvSysReg::SctlrEl1,
    HvSysReg::CpacrEl1,
    HvSysReg::Ttbr0El1,
    HvSysReg::Ttbr1El1,
    HvSysReg::TcrEl1,
    HvSysReg::ApiakeyloEl1,
    HvSysReg::ApiakeyhiEl1,
    HvSysReg::ApibkeyloEl1,
    HvSysReg::ApibkeyhiEl1,
    HvSysReg::ApdakeyloEl1,
    HvSysReg::ApdakeyhiEl1,
    HvSysReg::ApdbkeyloEl1,
    HvSysReg::ApdbkeyhiEl1,
    HvSysReg::ApgakeyloEl1,
    HvSysReg::ApgakeyhiEl1,
    HvSysReg::SpsrEl1,
    HvSysReg::ElrEl1,
    HvSysReg::SpEl0,
    HvSysReg::EsrEl1,
    HvSysReg::FarEl1,
    HvSysReg::ParEl1,
    HvSysReg::MairEl1,
    HvSysReg::AmairEl1,
    HvSysReg::VbarEl1,
    HvSysReg::ContextidrEl1,
    HvSysReg::TpidrEl1,
    HvSysReg::CntkctlEl1,
    HvSysReg::TpidrEl0,
    HvSysReg::TpidrroEl0,
    HvSysReg::CntvCtlEl0,
    HvSysReg::CntvCvalEl0,
    HvSysReg::CntpCtlEl0,
    HvSysReg::CntpCvalEl0,
    HvSysReg::SpEl1,
];

// Writable GIC ICC system registers (for full GIC snapshot/restore)
pub const HV_GIC_ICC_REGS: &[u16] = &[
    0xc230, // ICC_PMR_EL1
    0xc643, // ICC_BPR0_EL1
    0xc644, // ICC_AP0R0_EL1
    0xc648, // ICC_AP1R0_EL1
    0xc663, // ICC_BPR1_EL1
    0xc664, // ICC_CTLR_EL1
    0xc665, // ICC_SRE_EL1
    0xc666, // ICC_IGRPEN0_EL1
    0xc667, // ICC_IGRPEN1_EL1
];
