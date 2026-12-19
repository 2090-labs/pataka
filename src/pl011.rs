use std::io::Write;

pub const PL011_BASE: u64 = 0x0900_0000;
pub const PL011_SIZE: u64 = 0x1000;
pub const PL011_SPI_INTID: u32 = 33;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UartEvent {
    TaskPa(u64),
    Snapshot,
    Exit(i32),
}

#[derive(Clone)]
pub struct Pl011 {
    pub imsc: u32,
    pub ris: u32,
    pub lcr_h: u32,
    pub cr: u32,
    pub ibrd: u32,
    pub fbrd: u32,
    pub ifls: u32,
    pub tx_bytes: usize,
    pub saw_output: bool,
    line_buf: Vec<u8>,
}

impl Pl011 {
    pub fn new() -> Self {
        Self {
            imsc: 0,
            ris: 0,
            lcr_h: 0,
            cr: 0x0300,
            ibrd: 0,
            fbrd: 0,
            ifls: 0x12,
            tx_bytes: 0,
            saw_output: false,
            line_buf: Vec::with_capacity(256),
        }
    }

    pub fn from_regs(regs: [u32; 7]) -> Self {
        Self {
            imsc: regs[0],
            ris: regs[1],
            lcr_h: regs[2],
            cr: regs[3],
            ibrd: regs[4],
            fbrd: regs[5],
            ifls: regs[6],
            tx_bytes: 0,
            saw_output: false,
            line_buf: Vec::with_capacity(256),
        }
    }

    pub fn regs(&self) -> [u32; 7] {
        [
            self.imsc,
            self.ris,
            self.lcr_h,
            self.cr,
            self.ibrd,
            self.fbrd,
            self.ifls,
        ]
    }

    pub fn irq_pending(&self) -> bool {
        (self.ris & self.imsc) != 0
    }

    pub fn read(&self, offset: u64) -> u32 {
        match offset {
            0x000 => 0,
            0x004 => 0,
            0x018 => (1 << 4) | (1 << 7), // RXFE | TXFE
            0x024 => self.ibrd,
            0x028 => self.fbrd,
            0x02c => self.lcr_h,
            0x030 => self.cr,
            0x034 => self.ifls,
            0x038 => self.imsc,
            0x03c => self.ris,
            0x040 => self.ris & self.imsc,
            0xfe0 => 0x11,
            0xfe4 => 0x10,
            0xfe8 => 0x14,
            0xfec => 0x00,
            0xff0 => 0x0d,
            0xff4 => 0xf0,
            0xff8 => 0x05,
            0xffc => 0xb1,
            _ => 0,
        }
    }

    pub fn write(&mut self, offset: u64, val: u32, quiet: bool) -> Option<UartEvent> {
        match offset {
            0x000 => {
                let ch = (val & 0xff) as u8;
                if ch == b'\r' {
                    return None;
                }
                self.ris |= 1 << 5; // TXRIS
                if ch == b'\n' {
                    if let Some(ev) = self.parse_control_line() {
                        self.line_buf.clear();
                        return Some(ev);
                    }
                    self.saw_output = true;
                    self.tx_bytes += self.line_buf.len() + 1;
                    if !quiet {
                        let mut out = std::io::stdout().lock();
                        let _ = out.write_all(&self.line_buf);
                        let _ = out.write_all(b"\n");
                        let _ = out.flush();
                    }
                    self.line_buf.clear();
                } else {
                    if self.line_buf.len() < 4096 {
                        self.line_buf.push(ch);
                    }
                    // If not a control prefix, mark saw_output immediately on first real char
                    if !self.line_buf.starts_with(b"\x1b")
                        && !self.line_buf.is_empty()
                    {
                        self.saw_output = true;
                    }
                }
            }
            0x024 => self.ibrd = val,
            0x028 => self.fbrd = val,
            0x02c => self.lcr_h = val,
            0x030 => self.cr = val,
            0x034 => self.ifls = val,
            0x038 => self.imsc = val,
            0x044 => self.ris &= !val,
            _ => {}
        }
        None
    }

    fn parse_control_line(&self) -> Option<UartEvent> {
        let s = std::str::from_utf8(&self.line_buf).ok()?;
        let rest = s.strip_prefix("\x1b[NV_")?;
        if let Some(hex) = rest.strip_prefix("PA:") {
            let pa = u64::from_str_radix(hex.trim(), 16).ok()?;
            return Some(UartEvent::TaskPa(pa));
        }
        if rest == "SNAP" {
            return Some(UartEvent::Snapshot);
        }
        if let Some(code_str) = rest.strip_prefix("EXIT:") {
            let code = code_str.trim().parse::<i32>().ok()?;
            return Some(UartEvent::Exit(code));
        }
        None
    }
}
