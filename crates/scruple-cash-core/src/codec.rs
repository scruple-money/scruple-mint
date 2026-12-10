use crate::error::{CoreError, CoreResult};

/// Deterministic canonical binary encoder using unsigned LEB128 varints.
#[derive(Debug, Default, Clone)]
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_u32_le(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64_le(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Canonical minimal unsigned LEB128 varint.
    pub fn write_varint(&mut self, mut v: u64) {
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            self.buf.push(byte);
            if v == 0 {
                break;
            }
        }
    }
}

/// Strict canonical binary decoder (rejects overlong/non-minimal LEB128 varints,
/// overflows, out-of-bounds slices, and trailing bytes).
pub struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn ensure_eof(&self) -> CoreResult<()> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(CoreError::TrailingBytes(self.remaining()))
        }
    }

    pub fn read_u8(&mut self) -> CoreResult<u8> {
        if self.pos >= self.data.len() {
            return Err(CoreError::UnexpectedEof);
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }

    pub fn read_u32_le(&mut self) -> CoreResult<u32> {
        let slice = self.read_exact(4)?;
        Ok(u32::from_le_bytes(slice.try_into().unwrap()))
    }

    pub fn read_u64_le(&mut self) -> CoreResult<u64> {
        let slice = self.read_exact(8)?;
        Ok(u64::from_le_bytes(slice.try_into().unwrap()))
    }

    pub fn read_exact(&mut self, len: usize) -> CoreResult<&'a [u8]> {
        if self.remaining() < len {
            return Err(CoreError::UnexpectedEof);
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    pub fn read_array<const N: usize>(&mut self) -> CoreResult<[u8; N]> {
        let slice = self.read_exact(N)?;
        Ok(slice.try_into().unwrap())
    }

    /// Reads canonical unsigned LEB128 varint (rejects overlong/non-minimal encodings).
    pub fn read_varint(&mut self) -> CoreResult<u64> {
        let mut result: u64 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = self.read_u8()?;
            let low = (byte & 0x7f) as u64;
            // Reject non-canonical trailing zero byte (e.g. [0x80, 0x00]).
            if shift > 0 && byte == 0 {
                return Err(CoreError::NonCanonicalVarint);
            }
            if shift == 63 && low > 1 {
                return Err(CoreError::VarintOverflow);
            }
            result |= low << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift > 63 {
                return Err(CoreError::VarintOverflow);
            }
        }
    }

    pub fn read_varint_usize(&mut self, max: usize) -> CoreResult<usize> {
        let v = self.read_varint()?;
        if v > max as u64 {
            return Err(CoreError::OutOfBounds(format!("varint {v} > max {max}")));
        }
        Ok(v as usize)
    }

    pub fn read_varint_u32(&mut self, max: u32) -> CoreResult<u32> {
        let v = self.read_varint()?;
        if v > u64::from(max) {
            return Err(CoreError::OutOfBounds(format!("varint {v} > max {max}")));
        }
        Ok(v as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_and_strict_canonical_checks() {
        for &n in &[0u64, 1, 127, 128, 255, 16_384, 100_000_000, u64::MAX] {
            let mut enc = Encoder::new();
            enc.write_varint(n);
            let bytes = enc.into_bytes();
            let mut dec = Decoder::new(&bytes);
            assert_eq!(dec.read_varint().unwrap(), n);
            dec.ensure_eof().unwrap();
        }

        // Overlong encoding of 0 must be rejected.
        let mut dec = Decoder::new(&[0x80, 0x00]);
        assert!(matches!(
            dec.read_varint(),
            Err(CoreError::NonCanonicalVarint)
        ));

        // Overlong encoding of 1 must be rejected.
        let mut dec = Decoder::new(&[0x81, 0x00]);
        assert!(matches!(
            dec.read_varint(),
            Err(CoreError::NonCanonicalVarint)
        ));

        // 65-bit overflow must be rejected.
        let mut dec = Decoder::new(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02]);
        assert!(matches!(dec.read_varint(), Err(CoreError::VarintOverflow)));

        // Trailing bytes rejected by ensure_eof.
        let mut dec = Decoder::new(&[0x01, 0x00]);
        assert_eq!(dec.read_varint().unwrap(), 1);
        assert!(matches!(dec.ensure_eof(), Err(CoreError::TrailingBytes(1))));
    }
}
