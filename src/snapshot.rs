use std::sync::Arc;
use std::fs::{self, File};
use std::path::Path;

use crate::hv::{HvReg, HvSysReg, Vcpu, Vm, HV_GIC_ICC_REGS, SNAPSHOT_SYS_REGS};

const SNAP_MAGIC: &[u8; 8] = b"NANOVM02";
/// The same, followed by the state of CPUs 1 and up.
const SNAP_MAGIC_SMP: &[u8; 8] = b"NANOVM03";

/// Registers of one vCPU beyond the first.
#[derive(Clone)]
pub struct VcpuState {
    pub online: bool,
    pub gprs: [u64; 35],
    pub simd: [[u8; 16]; 32],
    pub sys: Vec<(u16, u64)>,
    pub icc: Vec<(u16, u64)>,
    /// Live GIC registers, to compare with; not part of a snapshot.
    pub gic: Option<Vec<u64>>,
}

impl Default for VcpuState {
    fn default() -> Self {
        Self { online: false, gprs: [0; 35], simd: [[0; 16]; 32], sys: Vec::new(), icc: Vec::new(), gic: None }
    }
}

impl VcpuState {
    /// Everything but the interrupt controller.
    pub fn registers(vcpu: &Vcpu) -> Result<Self, String> {
        let mut st = Self::default();
        for i in 0..35u32 {
            st.gprs[i as usize] = vcpu.get_reg(HvReg::from_u32(i).ok_or("invalid GPR index")?)?;
        }
        for i in 0..32u32 {
            st.simd[i as usize] = vcpu.get_simd(i)?;
        }
        for &reg in SNAPSHOT_SYS_REGS {
            st.sys.push((reg as u16, vcpu.get_sys_reg(reg)?));
        }
        Ok(st)
    }

    pub fn icc(vcpu: &Vcpu) -> Result<Vec<(u16, u64)>, String> {
        HV_GIC_ICC_REGS.iter().map(|&r| Ok((r, vcpu.get_icc_reg(r)?))).collect()
    }

    /// The clock and system registers, which the GIC needs before its own state is loaded.
    pub fn load_sys(&self, vcpu: &Vcpu, offset: u64) -> Result<(), String> {
        vcpu.set_vtimer_offset(offset)?;
        for &(id, val) in &self.sys {
            let reg = HvSysReg::from_u16(id).ok_or_else(|| format!("invalid HvSysReg id 0x{id:04x} in snapshot"))?;
            vcpu.set_sys_reg(reg, val)?;
        }
        Ok(())
    }

    pub fn load_rest(&self, vcpu: &Vcpu, guest_cntvct: u64) -> Result<(), String> {
        for &(id, val) in &self.icc {
            vcpu.set_icc_reg(id, val)?;
        }
        repend_timer(vcpu, &self.sys, guest_cntvct);
        for i in 0..32u32 {
            vcpu.set_simd(i, self.simd[i as usize])?;
        }
        for i in 0..35u32 {
            vcpu.set_reg(HvReg::from_u32(i).ok_or("invalid GPR index")?, self.gprs[i as usize])?;
        }
        Ok(())
    }
}

/// If CNTV_CVAL_EL0 was crossed while the snapshot was taken or restored, with the timer on
/// and unmasked, pend PPI 27 so no tick is ever lost.
fn repend_timer(vcpu: &Vcpu, sys: &[(u16, u64)], guest_cntvct: u64) {
    let get = |r: HvSysReg| sys.iter().find(|(id, _)| *id == r as u16).map(|(_, v)| *v);
    let (ctl, cval) = (get(HvSysReg::CntvCtlEl0).unwrap_or(0), get(HvSysReg::CntvCvalEl0).unwrap_or(u64::MAX));
    if (ctl & 0x3) == 0x1 && cval <= guest_cntvct.saturating_add(24_000) {
        let _ = vcpu.pend_ppi(27);
    }
}

#[derive(Clone)]
pub struct CpuSnapshot {
    pub gprs: [u64; 35], // X0..X30, PC, FPCR, FPSR, CPSR
    pub simd: [[u8; 16]; 32],
    pub sys: Vec<(u16, u64)>,
    pub icc: Vec<(u16, u64)>,
    /// Shared between the checkpoints of a world: it rarely differs.
    pub gic_state: Arc<Vec<u8>>,
    pub guest_cntvct: u64,
    pub task_pa: u64,
    pub pl011_regs: [u32; 7],
    pub prev_irq: bool,
    pub ram_size: u64,
    pub ram_base: u64,
    /// CPUs 1 and up (the fields above are CPU 0).
    pub others: Vec<VcpuState>,
}

impl CpuSnapshot {
    pub fn capture(vcpu: &Vcpu, ram_base: u64, ram_size: u64) -> Result<Self, String> {
        Self::capture_full(vcpu, None, 0, [0; 7], false, ram_base, ram_size)
    }

    pub fn capture_full(
        vcpu: &Vcpu,
        vm_for_gic: Option<&Vm>,
        task_pa: u64,
        pl011_regs: [u32; 7],
        prev_irq: bool,
        ram_base: u64,
        ram_size: u64,
    ) -> Result<Self, String> {
        let mut gprs = [0u64; 35];
        for i in 0..35u32 {
            let reg = HvReg::from_u32(i).ok_or("invalid GPR index")?;
            gprs[i as usize] = vcpu.get_reg(reg)?;
        }
        let mut simd = [[0u8; 16]; 32];
        for i in 0..32u32 {
            simd[i as usize] = vcpu.get_simd(i)?;
        }
        let mut sys = Vec::with_capacity(SNAPSHOT_SYS_REGS.len());
        for &reg in SNAPSHOT_SYS_REGS {
            sys.push((reg as u16, vcpu.get_sys_reg(reg)?));
        }

        let (gic_state, icc, guest_cntvct) = if let Some(vm) = vm_for_gic {
            // Sample virtual counter IMMEDIATELY before GIC serialization so cntvct doesn't drift past CVAL
            let cntvct = vcpu.get_guest_cntvct()?;
            let gic_state = Arc::new(vm.save_gic_state()?);
            let mut icc = Vec::with_capacity(HV_GIC_ICC_REGS.len());
            for &reg in HV_GIC_ICC_REGS {
                icc.push((reg, vcpu.get_icc_reg(reg)?));
            }
            (gic_state, icc, cntvct)
        } else {
            (Arc::default(), Vec::new(), 0)
        };

        Ok(Self {
            gprs,
            simd,
            sys,
            icc,
            gic_state,
            guest_cntvct,
            task_pa,
            pl011_regs,
            prev_irq,
            ram_size,
            ram_base,
            others: Vec::new(),
        })
    }

    pub fn restore(&self, vcpu: &Vcpu) -> Result<(), String> {
        self.restore_with_vm(vcpu, None)
    }

    /// True for a snapshot taken without the interrupt controller (see `fill_gic`).
    pub fn needs_gic(&self) -> bool {
        self.icc.is_empty()
    }

    /// Add the GIC state, ICC registers and virtual counter to a register-only snapshot.
    pub fn fill_gic(&mut self, vcpu: &Vcpu, gic_state: Arc<Vec<u8>>, guest_cntvct: u64) -> Result<(), String> {
        self.icc = VcpuState::icc(vcpu)?;
        self.gic_state = gic_state;
        self.guest_cntvct = guest_cntvct;
        Ok(())
    }

    pub fn restore_with_vm(&self, vcpu: &Vcpu, vm_for_gic: Option<&Vm>) -> Result<(), String> {
        match vm_for_gic {
            Some(vm) => self.restore_at(vcpu, Vcpu::vtimer_offset(self.guest_cntvct), || vm.restore_gic_state(&self.gic_state)),
            None => {
                let st = self.first();
                for &(id, val) in &st.sys {
                    let reg = HvSysReg::from_u16(id)
                        .ok_or_else(|| format!("invalid HvSysReg id 0x{id:04x} in snapshot"))?;
                    vcpu.set_sys_reg(reg, val)?;
                }
                VcpuState { icc: Vec::new(), sys: Vec::new(), ..st }.load_rest(vcpu, 0)
            }
        }
    }

    /// CPU 0 with the virtual clock at `offset`. `gic` loads the interrupt controller, which
    /// needs the system registers of every vCPU in place.
    pub fn restore_at(&self, vcpu: &Vcpu, offset: u64, gic: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        let st = self.first();
        st.load_sys(vcpu, offset)?;
        if !self.gic_state.is_empty() {
            gic()?;
        }
        st.load_rest(vcpu, self.guest_cntvct)
    }

    fn first(&self) -> VcpuState {
        VcpuState { online: true, gprs: self.gprs, simd: self.simd, sys: self.sys.clone(), icc: self.icc.clone(), gic: None }
    }

    pub fn save_state_file(&self, state_path: &Path) -> Result<(), String> {
        if let Some(parent) = state_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::write(state_path, self.to_bytes())
            .map_err(|e| format!("write {}: {e}", state_path.display()))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(4096 + self.gic_state.len());
        b.extend_from_slice(if self.others.is_empty() { SNAP_MAGIC } else { SNAP_MAGIC_SMP });
        b.extend_from_slice(&self.ram_base.to_le_bytes());
        b.extend_from_slice(&self.ram_size.to_le_bytes());
        b.extend_from_slice(&self.guest_cntvct.to_le_bytes());
        b.extend_from_slice(&self.task_pa.to_le_bytes());
        b.push(u8::from(self.prev_irq));
        for &r in &self.pl011_regs {
            b.extend_from_slice(&r.to_le_bytes());
        }
        for g in &self.gprs {
            b.extend_from_slice(&g.to_le_bytes());
        }
        for q in &self.simd {
            b.extend_from_slice(q);
        }
        b.extend_from_slice(&(self.sys.len() as u32).to_le_bytes());
        for (id, val) in &self.sys {
            b.extend_from_slice(&id.to_le_bytes());
            b.extend_from_slice(&val.to_le_bytes());
        }
        b.extend_from_slice(&(self.icc.len() as u32).to_le_bytes());
        for (id, val) in &self.icc {
            b.extend_from_slice(&id.to_le_bytes());
            b.extend_from_slice(&val.to_le_bytes());
        }
        b.extend_from_slice(&(self.gic_state.len() as u32).to_le_bytes());
        b.extend_from_slice(&self.gic_state);
        if !self.others.is_empty() {
            b.extend_from_slice(&(self.others.len() as u32).to_le_bytes());
        }
        for st in &self.others {
            b.push(u8::from(st.online));
            st.gprs.iter().for_each(|g| b.extend_from_slice(&g.to_le_bytes()));
            st.simd.iter().for_each(|q| b.extend_from_slice(q));
            for regs in [&st.sys, &st.icc] {
                b.extend_from_slice(&(regs.len() as u32).to_le_bytes());
                for (id, val) in regs {
                    b.extend_from_slice(&id.to_le_bytes());
                    b.extend_from_slice(&val.to_le_bytes());
                }
            }
        }
        b
    }

    pub fn save_dir(&self, dir: &Path, ram: &[u8]) -> Result<(), String> {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        self.save_state_file(&dir.join("snap.state"))?;

        crate::mem::write_sparse(&dir.join("snap.mem"), ram)
    }

    pub fn load_state_file(state_path: &Path) -> Result<Self, String> {
        let bytes = fs::read(state_path)
            .map_err(|e| format!("read {}: {e}", state_path.display()))?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let smp = bytes.get(..8) == Some(&SNAP_MAGIC_SMP[..]);
        if bytes.len() < 32 || (!smp && &bytes[0..8] != SNAP_MAGIC) {
            return Err("invalid snapshot magic".to_string());
        }
        let mut off = 8;
        fn take<'a>(b: &'a [u8], o: &mut usize, n: usize) -> Result<&'a [u8], String> {
            let end = o.checked_add(n).ok_or("snapshot offset overflow")?;
            let s = b.get(*o..end).ok_or("truncated snap.state")?;
            *o = end;
            Ok(s)
        }
        let read_u32 = |b: &[u8], o: &mut usize| -> Result<u32, String> {
            Ok(u32::from_le_bytes(take(b, o, 4)?.try_into().unwrap()))
        };
        let read_u64 = |b: &[u8], o: &mut usize| -> Result<u64, String> {
            Ok(u64::from_le_bytes(take(b, o, 8)?.try_into().unwrap()))
        };
        let read_u16 = |b: &[u8], o: &mut usize| -> Result<u16, String> {
            Ok(u16::from_le_bytes(take(b, o, 2)?.try_into().unwrap()))
        };

        let ram_base = read_u64(bytes, &mut off)?;
        let ram_size = read_u64(bytes, &mut off)?;
        let guest_cntvct = read_u64(bytes, &mut off)?;
        let task_pa = read_u64(bytes, &mut off)?;
        let prev_irq = take(bytes, &mut off, 1)?[0] != 0;
        let mut pl011_regs = [0u32; 7];
        for r in &mut pl011_regs {
            *r = read_u32(bytes, &mut off)?;
        }
        let mut gprs = [0u64; 35];
        for g in &mut gprs {
            *g = read_u64(bytes, &mut off)?;
        }
        let mut simd = [[0u8; 16]; 32];
        for q in &mut simd {
            q.copy_from_slice(take(bytes, &mut off, 16)?);
        }
        let sys_len = read_u32(bytes, &mut off)? as usize;
        if sys_len > 256 {
            return Err(format!("snapshot sys_len {sys_len} exceeds limit"));
        }
        let mut sys = Vec::with_capacity(sys_len);
        for _ in 0..sys_len {
            let id = read_u16(bytes, &mut off)?;
            if HvSysReg::from_u16(id).is_none() {
                return Err(format!("unknown HvSysReg id 0x{id:04x} in snap.state"));
            }
            let val = read_u64(bytes, &mut off)?;
            sys.push((id, val));
        }
        let icc_len = read_u32(bytes, &mut off)? as usize;
        if icc_len > 64 {
            return Err(format!("snapshot icc_len {icc_len} exceeds limit"));
        }
        let mut icc = Vec::with_capacity(icc_len);
        for _ in 0..icc_len {
            let id = read_u16(bytes, &mut off)?;
            let val = read_u64(bytes, &mut off)?;
            icc.push((id, val));
        }
        let gic_len = read_u32(bytes, &mut off)? as usize;
        if gic_len > 16 * 1024 * 1024 {
            return Err(format!("snapshot gic_len {gic_len} exceeds limit"));
        }
        let gic_state = Arc::new(take(bytes, &mut off, gic_len)?.to_vec());

        let mut others = Vec::new();
        let n = if smp { read_u32(bytes, &mut off)? } else { 0 };
        if n >= crate::cpus::MAX_CPUS {
            return Err(format!("snapshot has {} CPUs", n + 1));
        }
        for _ in 0..n {
            let mut st = VcpuState { online: take(bytes, &mut off, 1)?[0] != 0, ..Default::default() };
            for g in &mut st.gprs {
                *g = read_u64(bytes, &mut off)?;
            }
            for q in &mut st.simd {
                q.copy_from_slice(take(bytes, &mut off, 16)?);
            }
            for regs in [&mut st.sys, &mut st.icc] {
                let len = read_u32(bytes, &mut off)?;
                if len > 256 {
                    return Err("snapshot register list too long".to_string());
                }
                for _ in 0..len {
                    regs.push((read_u16(bytes, &mut off)?, read_u64(bytes, &mut off)?));
                }
            }
            others.push(st);
        }

        Ok(Self {
            gprs,
            simd,
            sys,
            icc,
            gic_state,
            guest_cntvct,
            task_pa,
            pl011_regs,
            prev_irq,
            ram_size,
            ram_base,
            others,
        })
    }

    pub fn load_state(dir: &Path) -> Result<(Self, File), String> {
        let snap = Self::load_state_file(&dir.join("snap.state"))?;
        let mem_file = File::open(dir.join("snap.mem"))
            .map_err(|e| format!("open snap.mem: {e}"))?;
        Ok((snap, mem_file))
    }
}
