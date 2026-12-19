use std::collections::BTreeMap;

const FDT_MAGIC: u32 = 0xd00dfeed;
const FDT_VERSION: u32 = 17;
const FDT_LAST_COMP_VERSION: u32 = 16;

const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_END: u32 = 9;

struct FdtBuilder {
    struct_buf: Vec<u8>,
    strings_buf: Vec<u8>,
    string_offsets: BTreeMap<String, u32>,
}

impl FdtBuilder {
    fn new() -> Self {
        Self {
            struct_buf: Vec::with_capacity(4096),
            strings_buf: Vec::with_capacity(1024),
            string_offsets: BTreeMap::new(),
        }
    }

    fn push_u32(&mut self, v: u32) {
        self.struct_buf.extend_from_slice(&v.to_be_bytes());
    }

    fn align4(&mut self) {
        while self.struct_buf.len() % 4 != 0 {
            self.struct_buf.push(0);
        }
    }

    fn intern_string(&mut self, s: &str) -> u32 {
        if let Some(&off) = self.string_offsets.get(s) {
            return off;
        }
        let off = self.strings_buf.len() as u32;
        self.strings_buf.extend_from_slice(s.as_bytes());
        self.strings_buf.push(0);
        self.string_offsets.insert(s.to_string(), off);
        off
    }

    fn begin_node(&mut self, name: &str) {
        self.push_u32(FDT_BEGIN_NODE);
        self.struct_buf.extend_from_slice(name.as_bytes());
        self.struct_buf.push(0);
        self.align4();
    }

    fn end_node(&mut self) {
        self.push_u32(FDT_END_NODE);
    }

    fn prop_raw(&mut self, name: &str, data: &[u8]) {
        let nameoff = self.intern_string(name);
        self.push_u32(FDT_PROP);
        self.push_u32(data.len() as u32);
        self.push_u32(nameoff);
        self.struct_buf.extend_from_slice(data);
        self.align4();
    }

    fn prop_empty(&mut self, name: &str) {
        self.prop_raw(name, &[]);
    }

    fn prop_u32(&mut self, name: &str, v: u32) {
        self.prop_raw(name, &v.to_be_bytes());
    }

    fn prop_u64(&mut self, name: &str, v: u64) {
        self.prop_raw(name, &v.to_be_bytes());
    }

    fn prop_u32_slice(&mut self, name: &str, vals: &[u32]) {
        let mut bytes = Vec::with_capacity(vals.len() * 4);
        for &v in vals {
            bytes.extend_from_slice(&v.to_be_bytes());
        }
        self.prop_raw(name, &bytes);
    }

    fn prop_str(&mut self, name: &str, s: &str) {
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        self.prop_raw(name, &b);
    }

    fn prop_str_list(&mut self, name: &str, list: &[&str]) {
        let mut b = Vec::new();
        for s in list {
            b.extend_from_slice(s.as_bytes());
            b.push(0);
        }
        self.prop_raw(name, &b);
    }

    fn finish(mut self) -> Vec<u8> {
        self.push_u32(FDT_END);

        let header_size = 40u32;
        let mem_rsv_size = 16u32; // empty 16-byte terminator
        let off_mem_rsvmap = header_size;
        let off_dt_struct = off_mem_rsvmap + mem_rsv_size;
        let size_dt_struct = self.struct_buf.len() as u32;
        let off_dt_strings = off_dt_struct + size_dt_struct;
        let size_dt_strings = self.strings_buf.len() as u32;
        let totalsize = off_dt_strings + size_dt_strings;

        let mut out = Vec::with_capacity(totalsize as usize);
        out.extend_from_slice(&FDT_MAGIC.to_be_bytes());
        out.extend_from_slice(&totalsize.to_be_bytes());
        out.extend_from_slice(&off_dt_struct.to_be_bytes());
        out.extend_from_slice(&off_dt_strings.to_be_bytes());
        out.extend_from_slice(&off_mem_rsvmap.to_be_bytes());
        out.extend_from_slice(&FDT_VERSION.to_be_bytes());
        out.extend_from_slice(&FDT_LAST_COMP_VERSION.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // boot_cpuid_phys
        out.extend_from_slice(&size_dt_strings.to_be_bytes());
        out.extend_from_slice(&size_dt_struct.to_be_bytes());

        // mem_rsvmap empty terminator
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&self.struct_buf);
        out.extend_from_slice(&self.strings_buf);
        out
    }
}

pub fn build_linux_fdt(
    ram_base: u64,
    ram_size: u64,
    cpus: u32,
    gicd_base: u64,
    gicr_base: u64,
    pl011_base: u64,
    initrd_range: Option<(u64, u64)>,
    bootargs: &str,
) -> Vec<u8> {
    let mut b = FdtBuilder::new();
    let phandle_intc = 1u32;
    let phandle_clk = 2u32;

    b.begin_node("");
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);
    b.prop_str("compatible", "linux,dummy-virt");
    b.prop_u32("interrupt-parent", phandle_intc);

    // /chosen
    b.begin_node("chosen");
    b.prop_str("bootargs", bootargs);
    b.prop_str("stdout-path", "/pl011@9000000");
    if let Some((start, end)) = initrd_range {
        b.prop_u64("linux,initrd-start", start);
        b.prop_u64("linux,initrd-end", end);
    }
    b.end_node();

    // /memory
    b.begin_node(&format!("memory@{ram_base:x}"));
    b.prop_str("device_type", "memory");
    b.prop_u32_slice(
        "reg",
        &[
            (ram_base >> 32) as u32,
            ram_base as u32,
            (ram_size >> 32) as u32,
            ram_size as u32,
        ],
    );
    b.end_node();

    // /cpus
    b.begin_node("cpus");
    b.prop_u32("#address-cells", 1);
    b.prop_u32("#size-cells", 0);
    for i in 0..cpus {
        b.begin_node(&format!("cpu@{i}"));
        b.prop_str("device_type", "cpu");
        b.prop_str("compatible", "arm,arm-v8");
        b.prop_u32("reg", i);
        b.prop_str("enable-method", "psci");
        b.end_node();
    }
    b.end_node();

    // /psci
    b.begin_node("psci");
    b.prop_str_list("compatible", &["arm,psci-1.0", "arm,psci-0.2"]);
    b.prop_str("method", "hvc");
    b.end_node();

    // /timer (PPIs 13, 14, 11, 10 -> INTIDs 29, 30, 27, 26; level low 0x8)
    b.begin_node("timer");
    b.prop_str("compatible", "arm,armv8-timer");
    b.prop_empty("always-on");
    b.prop_u32_slice(
        "interrupts",
        &[
            1, 13, 0x04, // sec phys
            1, 14, 0x04, // non-sec phys
            1, 11, 0x04, // virt
            1, 10, 0x04, // hyp
        ],
    );
    b.end_node();

    // /intc (GICv3)
    b.begin_node(&format!("intc@{gicd_base:x}"));
    b.prop_str("compatible", "arm,gic-v3");
    b.prop_empty("interrupt-controller");
    b.prop_u32("#interrupt-cells", 3);
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);
    b.prop_u32("phandle", phandle_intc);
    b.prop_u32_slice(
        "reg",
        &[
            (gicd_base >> 32) as u32,
            gicd_base as u32,
            0,
            0x10000,
            (gicr_base >> 32) as u32,
            gicr_base as u32,
            0,
            0x20000 * cpus, // one redistributor per CPU
        ],
    );
    b.end_node();

    // /apb-pclk
    b.begin_node("apb-pclk");
    b.prop_str("compatible", "fixed-clock");
    b.prop_u32("#clock-cells", 0);
    b.prop_u32("clock-frequency", 24_000_000);
    b.prop_str("clock-output-names", "clk24mhz");
    b.prop_u32("phandle", phandle_clk);
    b.end_node();

    // /pl011
    b.begin_node(&format!("pl011@{pl011_base:x}"));
    b.prop_str_list("compatible", &["arm,pl011", "arm,primecell"]);
    b.prop_u32_slice(
        "reg",
        &[
            (pl011_base >> 32) as u32,
            pl011_base as u32,
            0,
            0x1000,
        ],
    );
    // SPI 1 -> INTID 33, level high (4)
    b.prop_u32_slice("interrupts", &[0, 1, 4]);
    b.prop_u32_slice("clocks", &[phandle_clk, phandle_clk]);
    b.prop_str_list("clock-names", &["uartclk", "apb_pclk"]);
    b.end_node();

    b.end_node();
    b.finish()
}
