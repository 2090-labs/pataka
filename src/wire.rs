//! Numbers and byte strings in a row: the form of saved checkpoints and of messages between
//! the main process and its VM processes. Reading never trusts a length.

#[derive(Default)]
pub struct Out(pub Vec<u8>);

impl Out {
    pub fn num(&mut self, n: u64) -> &mut Self {
        self.0.extend_from_slice(&n.to_le_bytes());
        self
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.num(b.len() as u64);
        self.0.extend_from_slice(b);
        self
    }
}

pub struct In<'a>(pub &'a [u8]);

impl<'a> In<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let (a, b) = self.0.split_at_checked(n).ok_or("cut short")?;
        self.0 = b;
        Ok(a)
    }
    pub fn num(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn bytes(&mut self) -> Result<&'a [u8], String> {
        let n = self.num()?;
        self.take(usize::try_from(n).map_err(|_| "cut short")?)
    }
    pub fn str(&mut self) -> Result<String, String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| "bad text".to_string())
    }
}
