//! # Device Fingerprint
//!
//! Generate a unique device fingerprint by collecting hardware identifiers from Windows devices.
//!
//! ## Features
//!
//! - No admin rights required
//! - Uses only Windows native APIs
//! - Generates SHA256 format device fingerprint
//!
//! ## Usage Example
//!
//! ```rust,no_run
//! use device_fingerprint::{generate, verify};
//!
//! // Generate device fingerprint
//! let fingerprint = generate();
//! println!("Device Fingerprint: {}", fingerprint);
//!
//! // Verify device fingerprint
//! let is_valid = verify(&fingerprint);
//! assert!(is_valid);
//! ```
//!
//! ## Collected Information
//!
//! | Component | Source | Description |
//! |-----------|--------|-------------|
//! | Machine GUID | Registry | Unique identifier generated during Windows installation |
//! | CPU ID | CPUID instruction | Processor vendor and feature information |
//!
//! ## Optional Features
//!
//! Provides `wmic_uuid()` method to get SMBIOS UUID via WMI, which can be manually integrated into fingerprint calculation.

use sha2::{Digest, Sha256};

/// Hardware information collectors module
pub mod collectors {
    use std::process::Command;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_SZ, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };

    /// Get Machine GUID
    ///
    /// Reads `MachineGuid` from registry `HKLM\SOFTWARE\Microsoft\Cryptography`.
    /// This value is generated during Windows installation and changes after OS reinstall.
    ///
    /// # Returns
    ///
    /// - `Some(String)` - Successfully retrieved GUID, format like `c7d53fd7-f424-4d67-a851-2cda6a2efce8`
    /// - `None` - Failed to retrieve
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use device_fingerprint::collectors::machine_guid;
    ///
    /// if let Some(guid) = machine_guid() {
    ///     println!("Machine GUID: {}", guid);
    /// }
    /// ```
    pub fn machine_guid() -> Option<String> {
        const SUBKEY: &[u16] = &[
            'S' as u16,
            'O' as u16,
            'F' as u16,
            'T' as u16,
            'W' as u16,
            'A' as u16,
            'R' as u16,
            'E' as u16,
            '\\' as u16,
            'M' as u16,
            'i' as u16,
            'c' as u16,
            'r' as u16,
            'o' as u16,
            's' as u16,
            'o' as u16,
            'f' as u16,
            't' as u16,
            '\\' as u16,
            'C' as u16,
            'r' as u16,
            'y' as u16,
            'p' as u16,
            't' as u16,
            'o' as u16,
            'g' as u16,
            'r' as u16,
            'a' as u16,
            'p' as u16,
            'h' as u16,
            'y' as u16,
            0,
        ];

        const VALUE_NAME: &[u16] = &[
            'M' as u16, 'a' as u16, 'c' as u16, 'h' as u16, 'i' as u16, 'n' as u16, 'e' as u16,
            'G' as u16, 'u' as u16, 'i' as u16, 'd' as u16, 0,
        ];

        unsafe {
            let mut hkey = std::ptr::null_mut();
            let result = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                SUBKEY.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut hkey,
            );

            if result != ERROR_SUCCESS {
                return None;
            }

            let mut data_type: u32 = 0;
            let mut data_size: u32 = 0;
            let result = RegQueryValueExW(
                hkey,
                VALUE_NAME.as_ptr(),
                std::ptr::null_mut(),
                &mut data_type,
                std::ptr::null_mut(),
                &mut data_size,
            );

            if result != ERROR_SUCCESS {
                RegCloseKey(hkey);
                return None;
            }

            if data_type != REG_SZ {
                RegCloseKey(hkey);
                return None;
            }

            let mut buffer = vec![0u16; (data_size / 2) as usize];
            let result = RegQueryValueExW(
                hkey,
                VALUE_NAME.as_ptr(),
                std::ptr::null_mut(),
                &mut data_type,
                buffer.as_mut_ptr().cast(),
                &mut data_size,
            );

            RegCloseKey(hkey);

            if result != ERROR_SUCCESS {
                return None;
            }

            let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
            let guid = String::from_utf16_lossy(&buffer[..len]);
            Some(guid)
        }
    }

    /// Get CPU ID
    ///
    /// Uses CPUID instruction to get processor vendor and feature information.
    /// This value is bound to the physical CPU and changes after CPU replacement.
    ///
    /// # Returns
    ///
    /// - `Some(String)` - CPU information string
    /// - `None` - Failed to retrieve (non x86/x86_64 architecture)
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use device_fingerprint::collectors::cpu_id;
    ///
    /// if let Some(cpu) = cpu_id() {
    ///     println!("CPU ID: {}", cpu);
    /// }
    /// ```
    pub fn cpu_id() -> Option<String> {
        #[cfg(target_arch = "x86")]
        use std::arch::x86::__cpuid;
        #[cfg(target_arch = "x86_64")]
        use std::arch::x86_64::__cpuid;

        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            unsafe {
                // CPUID EAX=0: Get vendor ID
                let cpuid0 = __cpuid(0);
                let vendor = format!(
                    "{}{}{}",
                    std::str::from_utf8(&cpuid0.ebx.to_le_bytes()).unwrap_or(""),
                    std::str::from_utf8(&cpuid0.edx.to_le_bytes()).unwrap_or(""),
                    std::str::from_utf8(&cpuid0.ecx.to_le_bytes()).unwrap_or("")
                );

                // CPUID EAX=1: Get processor signature and features
                let cpuid1 = __cpuid(1);
                let processor_signature = cpuid1.eax;
                let processor_features = cpuid1.edx;

                let cpu_info = format!(
                    "{}-{:08X}-{:08X}",
                    vendor, processor_signature, processor_features
                );

                Some(cpu_info)
            }
        }

        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        {
            None
        }
    }

    /// Get SMBIOS UUID via WMIC command
    ///
    /// Calls `wmic csproduct get UUID` to get motherboard UUID.
    ///
    /// > **Note**: This method is implemented by calling an external process, essentially using WMI.
    ///
    /// # Returns
    ///
    /// - `Some(String)` - UUID string
    /// - `None` - Failed to retrieve
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use device_fingerprint::collectors::wmic_uuid;
    ///
    /// if let Some(uuid) = wmic_uuid() {
    ///     println!("SMBIOS UUID: {}", uuid);
    /// }
    /// ```
    pub fn wmic_uuid() -> Option<String> {
        let output = Command::new("wmic")
            .args(["csproduct", "get", "UUID"])
            .output()
            .ok()?;

        if !output.status.success() {
            return None;
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            // Skip header and empty lines, UUID format is 8-4-4-4-12
            if !trimmed.is_empty() && trimmed != "UUID" && trimmed.len() == 36 {
                return Some(trimmed.to_string());
            }
        }

        None
    }
}

/// Generate unique device fingerprint
///
/// Combines Machine GUID and CPU ID to generate a SHA256 hash.
///
/// # Returns
///
/// Returns a 64-character hexadecimal SHA256 hash string.
///
/// # Example
///
/// ```rust,no_run
/// use device_fingerprint::generate;
///
/// let fingerprint = generate();
/// println!("Device Fingerprint: {}", fingerprint);
/// assert_eq!(fingerprint.len(), 64);
/// ```
pub fn generate() -> String {
    let mut hasher = Sha256::new();

    if let Some(guid) = collectors::machine_guid() {
        hasher.update(guid.as_bytes());
    }

    if let Some(cpu) = collectors::cpu_id() {
        hasher.update(cpu.as_bytes());
    }

    format!("{:x}", hasher.finalize())
}

/// Verify if device fingerprint matches
///
/// Regenerates the current device's fingerprint and performs strict comparison with the provided fingerprint.
///
/// # Arguments
///
/// * `expected` - Expected device fingerprint string
///
/// # Returns
///
/// - `true` - Fingerprint matches
/// - `false` - Fingerprint does not match
///
/// # Example
///
/// ```rust,no_run
/// use device_fingerprint::{generate, verify};
///
/// let fingerprint = generate();
/// assert!(verify(&fingerprint));
/// assert!(!verify("invalid_fingerprint"));
/// ```
pub fn verify(expected: &str) -> bool {
    let current = generate();
    current == expected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_fingerprint() {
        let fp = generate();
        assert_eq!(
            fp.len(),
            64,
            "Fingerprint should be a 64-character SHA256 hash"
        );
        assert!(
            fp.chars().all(|c| c.is_ascii_hexdigit()),
            "Fingerprint should be a hexadecimal string"
        );
    }

    #[test]
    fn test_verify_fingerprint() {
        let fp = generate();
        assert!(
            verify(&fp),
            "Verifying current device fingerprint should succeed"
        );
        assert!(
            !verify("0000000000000000000000000000000000000000000000000000000000000000"),
            "Verifying incorrect fingerprint should fail"
        );
    }

    #[test]
    fn test_fingerprint_consistency() {
        let fp1 = generate();
        let fp2 = generate();
        assert_eq!(
            fp1, fp2,
            "Multiple generations should produce consistent fingerprints"
        );
    }

    #[test]
    fn test_machine_guid() {
        let guid = collectors::machine_guid();
        assert!(guid.is_some(), "Machine GUID should be retrievable");
        if let Some(g) = guid {
            assert_eq!(g.len(), 36, "GUID format should be 36 characters");
        }
    }

    #[test]
    fn test_cpu_id() {
        let cpu = collectors::cpu_id();
        assert!(cpu.is_some(), "CPU ID should be retrievable");
    }
}
