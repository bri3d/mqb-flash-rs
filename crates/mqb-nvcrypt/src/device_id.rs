//! Recover the 12-byte Tricore Device ID from a program-flash dump.
//!
//! The Device ID keys every encrypted NVRAM channel ([`crate::hitag2`]). A
//! bank-0 PMEM dump holds a copy at `0x80014200`, in the OTP area between
//! SBOOT and CBOOT, so a full flash read suffices to decrypt that ECU's DFlash.
//!
//! Byte order is the order the boot code stages it to `0xD0000000`, which is
//! what [`crate::hitag2::derive_key`] and [`crate::hitag2::derive_iv`] consume.

use mqb_bytes::read_u32_le;

/// Default base address of a bank-0 program-flash image.
pub const FLASH_BASE: u32 = 0x8000_0000;

/// Address of the Device ID copy in the OTP area.
pub const DEVICE_ID_ADDR: u32 = 0x8001_4200;

/// Length of the Device ID.
pub const DEVICE_ID_LEN: usize = 12;

/// SHA-256 round-constant table in the OTP area. Anchor: if its first two
/// words are here, the image is a bank-0 dump at the assumed base.
const OTP_SHA256_K_ADDR: u32 = 0x8001_4308;

/// Why a Device ID could not be read from a flash image.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeviceIdError {
    /// SHA-256 constant table not at the expected address: not a bank-0 image
    /// at the assumed base.
    #[error(
        "no OTP signature at base 0x{base:08X}: not a bank-0 program-flash dump, \
         or wrong base address (DFlash and bank-1 dumps fail this way)"
    )]
    NoOtpSignature { base: u32 },

    /// Image too short to contain the Device ID at the given address.
    #[error("flash image too short to hold a Device ID at 0x{addr:08X}")]
    TooShort { addr: u32 },

    /// Slot is all `0x00` or all `0xFF`: never programmed.
    #[error("Device ID slot at 0x{addr:08X} is blank (never programmed)")]
    Blank { addr: u32 },
}

/// Read the 12-byte Device ID from a program-flash dump.
///
/// `base` is the image start address, `addr` the Device ID address; normally
/// [`FLASH_BASE`] / [`DEVICE_ID_ADDR`].
pub fn extract_device_id(
    flash: &[u8],
    base: u32,
    addr: u32,
) -> Result<[u8; DEVICE_ID_LEN], DeviceIdError> {
    let word = |a: u32| -> Option<u32> {
        let off = a.checked_sub(base)? as usize;
        (off + 4 <= flash.len()).then(|| read_u32_le(flash, off))
    };

    // Check the SHA-256 anchor first.
    if word(OTP_SHA256_K_ADDR) != Some(0x428A_2F98)
        || word(OTP_SHA256_K_ADDR + 4) != Some(0x7137_4491)
    {
        return Err(DeviceIdError::NoOtpSignature { base });
    }

    let off = addr
        .checked_sub(base)
        .ok_or(DeviceIdError::TooShort { addr })? as usize;
    if off + DEVICE_ID_LEN > flash.len() {
        return Err(DeviceIdError::TooShort { addr });
    }

    let mut id = [0u8; DEVICE_ID_LEN];
    id.copy_from_slice(&flash[off..off + DEVICE_ID_LEN]);
    if id.iter().all(|&b| b == id[0]) {
        return Err(DeviceIdError::Blank { addr });
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic image with the OTP anchor and a Device ID in place.
    fn image(id: [u8; DEVICE_ID_LEN]) -> Vec<u8> {
        let mut flash = vec![0u8; 0x20000];
        let k = (OTP_SHA256_K_ADDR - FLASH_BASE) as usize;
        flash[k..k + 4].copy_from_slice(&0x428A_2F98u32.to_le_bytes());
        flash[k + 4..k + 8].copy_from_slice(&0x7137_4491u32.to_le_bytes());
        let d = (DEVICE_ID_ADDR - FLASH_BASE) as usize;
        flash[d..d + DEVICE_ID_LEN].copy_from_slice(&id);
        flash
    }

    #[test]
    fn reads_the_id_when_the_anchor_is_present() {
        let id = [
            0x44, 0x80, 0x05, 0x11, 0x18, 0xa0, 0x48, 0x29, 0x02, 0x0c, 0x00, 0x20,
        ];
        assert_eq!(
            extract_device_id(&image(id), FLASH_BASE, DEVICE_ID_ADDR),
            Ok(id)
        );
    }

    /// A DFlash dump or wrong base is refused rather than yielding a wrong key.
    #[test]
    fn refuses_an_image_without_the_otp_anchor() {
        let flash = vec![0u8; 0x20000];
        assert_eq!(
            extract_device_id(&flash, FLASH_BASE, DEVICE_ID_ADDR),
            Err(DeviceIdError::NoOtpSignature { base: FLASH_BASE })
        );
    }

    #[test]
    fn refuses_a_blank_slot() {
        let flash = image([0xFF; DEVICE_ID_LEN]);
        assert_eq!(
            extract_device_id(&flash, FLASH_BASE, DEVICE_ID_ADDR),
            Err(DeviceIdError::Blank {
                addr: DEVICE_ID_ADDR
            })
        );
    }

    #[test]
    fn refuses_a_truncated_image() {
        let mut flash = image([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        flash.truncate((DEVICE_ID_ADDR - FLASH_BASE) as usize + 4);
        // The anchor is past the truncation point, so this reports a missing
        // signature rather than a short read. Either way it is refused.
        assert!(extract_device_id(&flash, FLASH_BASE, DEVICE_ID_ADDR).is_err());
    }
}
