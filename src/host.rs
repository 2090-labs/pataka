//! What a guest can ask its host for, split in two. This half reads a request from the
//! guest's shared pages and writes the answer back; the other half, behind `Host`, decides
//! and does it. In a VM process (`vm.rs`) that other half is in the main process, across a
//! socket, because the VM process itself may open no file and no connection.

use crate::arena::{arena_read, arena_write, PreWrite, FS_RPC_DATA_MAX, FS_RPC_OFF, NET_RPC_DATA_MAX, NET_RPC_OFF};
use crate::net_proxy::{NET_OP_CONNECT, NET_OP_HTTP, NET_OP_SEND};

/// A file request: a path below a mount. Mounts are read-only.
pub struct FsCall {
    pub op: u64,
    pub mount: u64,
    pub off: u64,
    pub size: u64,
    pub path: String,
}

pub trait Host: Send {
    /// A negative number is an errno. 0 means the data is the answer.
    fn fs(&mut self, call: &FsCall) -> (i64, Vec<u8>);
    fn net(&mut self, op: u64, fd: u64, arg: u64, data: &[u8]) -> (i64, Vec<u8>);
}

/// Answer the file request in the guest's shared pages. `pre` hears of each range before it
/// is written.
pub fn handle_fs_rpc(ram: &mut [u8], pages: &[u64], host: &mut dyn Host, pre: PreWrite) -> Result<(), String> {
    let hdr = arena_read(ram, pages, FS_RPC_OFF, 48);
    if hdr.len() < 48 {
        return Ok(());
    }
    let rd = |o: usize| u64::from_le_bytes(hdr[o..o + 8].try_into().unwrap());
    let path = arena_read(ram, pages, FS_RPC_OFF + 64, (rd(40) as usize).min(8192));
    let path = String::from_utf8_lossy(&path).into_owned();
    let (ret, mut data) = host.fs(&FsCall { op: rd(0), mount: rd(8), off: rd(16), size: rd(32), path });
    data.truncate(FS_RPC_DATA_MAX);
    pre(ram, FS_RPC_OFF, 64 + data.len());
    if !data.is_empty() {
        arena_write(ram, pages, FS_RPC_OFF + 64, &data)?;
    }
    let ret = if ret == 0 { data.len() as i64 } else { ret };
    arena_write(ram, pages, FS_RPC_OFF + 24, &ret.to_le_bytes())
}

/// Answer the network request in the guest's shared pages.
pub fn handle_net_rpc(ram: &mut [u8], pages: &[u64], host: &mut dyn Host, pre: PreWrite) -> Result<(), String> {
    let hdr = arena_read(ram, pages, NET_RPC_OFF, 32);
    if hdr.len() < 32 {
        return Ok(());
    }
    let rd = |o: usize| u64::from_le_bytes(hdr[o..o + 8].try_into().unwrap());
    let (op, fd, arg) = (rd(0), rd(8), rd(16));
    let len = match op {
        NET_OP_CONNECT => ((arg >> 16) as usize).min(512),
        NET_OP_SEND | NET_OP_HTTP => (arg as usize).min(NET_RPC_DATA_MAX),
        _ => 0,
    };
    let data = arena_read(ram, pages, NET_RPC_OFF + 64, len);
    let (ret, mut out) = host.net(op, fd, arg, &data);
    out.truncate(NET_RPC_DATA_MAX);
    pre(ram, NET_RPC_OFF, 64 + out.len());
    if !out.is_empty() {
        arena_write(ram, pages, NET_RPC_OFF + 64, &out)?;
    }
    arena_write(ram, pages, NET_RPC_OFF + 24, &ret.to_le_bytes())
}
