//! Device fingerprint collection example program

use device_fingerprint::{collectors, generate, verify};

fn main() {
    println!("========== Device Fingerprint Collection Test ==========\n");

    // Test Machine GUID
    println!("--- Machine GUID ---");
    match collectors::machine_guid() {
        Some(guid) => println!("Machine GUID: {}\n", guid),
        None => println!("Machine GUID: Failed to retrieve\n"),
    }

    // Test CPU ID
    println!("--- CPU ID ---");
    match collectors::cpu_id() {
        Some(cpu) => println!("CPU ID: {}\n", cpu),
        None => println!("CPU ID: Failed to retrieve\n"),
    }

    // Test WMIC UUID (optional method)
    println!("--- WMIC UUID (Optional) ---");
    match collectors::wmic_uuid() {
        Some(uuid) => println!("WMIC UUID: {}\n", uuid),
        None => println!("WMIC UUID: Failed to retrieve\n"),
    }

    // Generate device fingerprint
    println!("--- Generate Device Fingerprint ---");
    let fingerprint = generate();
    println!("========================================");
    println!("Device Fingerprint (SHA256): {}", fingerprint);
    println!("========================================\n");

    // Verify fingerprint
    println!("--- Verify Fingerprint ---");
    let is_valid = verify(&fingerprint);
    println!(
        "Verification Result: {}",
        if is_valid { "Match" } else { "Mismatch" }
    );
}
