//! The two CRC-16 variants used by Simos18 NVRAM. Do not mix them up.
//!
//! * [`crc16_8005`]: poly `0x8005`, reflected (table built from `0xA001`).
//!   Both DFlash record layers; seed [`INIT_INNER`] for the inner content
//!   prefix, [`INIT_OUTER`] for the outer record trailer.
//! * [`crc16_ccitt_false`]: poly `0x1021`, init `0xFFFF`, MSB-first, no
//!   reflection, no final XOR. Immobilizer `datStat` / `datDat` sub-records
//!   and the diagnostic login PIN.

/// Seed for the inner content CRC, stored as a 2-byte LE prefix on
/// `record_way 1` channels.
pub const INIT_INNER: u16 = 0xABCD;

/// Seed for the outer record CRC, stored BE after the record marker.
pub const INIT_OUTER: u16 = 0xA55A;

/// Reflected table for poly `0x8005` (`0xA001` reflected).
const TABLE: [u16; 256] = build_table();

const fn build_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u16;
        let mut bit = 0;
        while bit < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xA001
            } else {
                c >> 1
            };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

/// CRC-16 poly `0x8005` (reflected) over `data`, seeded with `init`.
pub fn crc16_8005(init: u16, data: &[u8]) -> u16 {
    let mut crc = init;
    for &byte in data {
        crc = TABLE[((crc ^ byte as u16) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// CRC-16/CCITT-FALSE: poly `0x1021`, init `0xFFFF`, MSB-first, no reflection,
/// no final XOR. Immobilizer `datStat` / `datDat` and the diagnostic login PIN.
pub fn crc16_ccitt_false(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Table entries pinned against the table the Python tool embeds.
    #[test]
    fn table_matches_embedded_reference() {
        assert_eq!(TABLE[0], 0x0000);
        assert_eq!(TABLE[1], 0xC0C1);
        assert_eq!(TABLE[2], 0xC181);
        assert_eq!(TABLE[3], 0x0140);
        assert_eq!(TABLE[255], 0x4040);
    }

    /// Outer [T] record CRC from NVCRYPT.md: channel 0x2A's 8-byte record plus
    /// trailer CRCs to 0x50AE.
    #[test]
    fn outer_crc_matches_documented_record() {
        let data = hex("600c00555500007e0500000100462a");
        assert_eq!(crc16_8005(INIT_OUTER, &data), 0x50AE);
    }

    /// Inner [P] content CRC from NVCRYPT.md: channel 1's content without the
    /// 2-byte prefix CRCs to 0x2042.
    #[test]
    fn inner_crc_matches_documented_record() {
        let data = hex("3131315343384630483830300000");
        assert_eq!(crc16_8005(INIT_INNER, &data), 0x2042);
    }

    /// CCITT-FALSE against the canonical "123456789" check value.
    #[test]
    fn ccitt_false_check_value() {
        assert_eq!(crc16_ccitt_false(b"123456789"), 0x29B1);
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
