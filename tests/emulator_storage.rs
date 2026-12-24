// Build these tests only with the cloud feature - Purpose: The default build has no cloud code
#![cfg(feature = "cloud_storage")]
// Import the process runner - Purpose: Run the real program and the seeding helper
use std::process::Command;

// Name the published Azurite development key - Purpose: The emulator documents it and it protects nothing
const AZURITE_KEY: &str = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

// Define environment_pairs - Purpose: Point the standard variables at the local emulators with dummy credentials
fn environment_pairs() -> [(&'static str, &'static str); 8] {
    // Return the pairs - Purpose: Local addresses only
    [("AWS_ENDPOINT", "http://127.0.0.1:5001"), ("AWS_ALLOW_HTTP", "true"), ("AWS_REGION", "us-east-1"), ("AWS_ACCESS_KEY_ID", "dummy"), ("AWS_SECRET_ACCESS_KEY", "dummy"), ("STORAGE_EMULATOR_HOST", "127.0.0.1:4443"), ("AZURE_STORAGE_USE_EMULATOR", "true"), ("AZURE_STORAGE_ACCOUNT_NAME", "devstoreaccount1")]
}

// Define seed with a platform and a container - Purpose: Create the container and upload the two inputs
fn seed(platform: &str, container: &str) -> bool {
    // Name the helper and inputs - Purpose: Paths from the repository root
    let root = env!("CARGO_MANIFEST_DIR");
    // Run the helper - Purpose: Standard library Python only
    Command::new("python3").args(["-I", &format!("{root}/tests/common/prepare_emulators.py"), platform, container, AZURITE_KEY, "pipeline.yaml", &format!("{root}/conformance/inputs/pipeline_kubeflow.yaml"), "environment.yaml", &format!("{root}/conformance/inputs/environment_kubeflow.yaml")]).status().is_ok_and(|status| status.success())
}

// Define run_program with words - Purpose: Run the built program against the emulators
fn run_program(words: &[&str]) -> (i32, String, String) {
    // Run it - Purpose: Real process and real adapters
    let output = Command::new(env!("CARGO_BIN_EXE_pipeline_trust_boundary_map")).args(words).envs(environment_pairs()).output().unwrap();
    // Return code and texts - Purpose: Assertions
    (output.status.code().unwrap_or(-1), String::from_utf8_lossy(&output.stdout).to_string(), String::from_utf8_lossy(&output.stderr).to_string())
}

// Define enabled - Purpose: A plain cargo test never touches the network
fn enabled() -> bool {
    // Read the switch - Purpose: Only the value one turns the tests on
    let on = std::env::var("EMULATOR_TESTS").is_ok_and(|value| value == "1");
    // Conditional block: say that nothing ran - Purpose: A silent pass would mislead
    if !on {
        // Print the note - Purpose: Visible with --nocapture
        println!("SKIPPED: set EMULATOR_TESTS=1 to run against the local emulators");
    }
    // Return the switch - Purpose: Tests return early when off
    on
}

// Define round_trip with a platform, a container and the address start - Purpose: Read inputs, write the report, read it back
fn round_trip(platform: &str, container: &str, start: &str) {
    // Seed the store - Purpose: A silent failure would hide an untested path
    assert!(seed(platform, container), "the {platform} emulator could not be seeded");
    // Map from the store and write to it - Purpose: Read and write through the adapter
    let (code, _, error) = run_program(&["map", "--pipeline", &format!("{start}/pipeline.yaml"), "--environment", &format!("{start}/environment.yaml"), "--output", &format!("{start}/report.json")]);
    // Check the finding code - Purpose: Planted faults
    assert_eq!(code, 1, "{error}");
    // Write a price table locally - Purpose: The cost command needs one
    let prices = std::env::temp_dir().join(format!("{container}-prices.json"));
    // Save it - Purpose: No prices are needed for unknown costs
    std::fs::write(&prices, r#"{"schema_version":1,"currency":"USD","prices":[]}"#).unwrap();
    // Read the report back - Purpose: Proves the write arrived
    let (code, output, error) = run_program(&["cost", "--report", &format!("{start}/report.json"), "--prices", &prices.to_string_lossy()]);
    // Check success - Purpose: The stored report parsed
    assert_eq!(code, 0, "{error}");
    // Check content - Purpose: The crossings came through
    assert!(output.contains("training/train"), "{output}");
    // A missing object is unreadable - Purpose: Exit code three
    assert_eq!(run_program(&["cost", "--report", &format!("{start}/absent.json"), "--prices", &prices.to_string_lossy()]).0, 3);
}

// Test Amazon against moto - Purpose: Read and write
#[test]
fn amazon_round_trip_on_the_emulator() {
    // Conditional block: switched off - Purpose: Skip
    if enabled() {
        // Run the round trip - Purpose: Unique bucket name
        round_trip("s3", "ptbm-emulator-test", "s3://ptbm-emulator-test");
    }
}

// Test Azure against Azurite - Purpose: Read and write
#[test]
fn azure_round_trip_on_the_emulator() {
    // Conditional block: switched off - Purpose: Skip
    if enabled() {
        // Run the round trip - Purpose: Unique container name
        round_trip("azure", "ptbm-emulator-test", "abfss://ptbm-emulator-test");
    }
}

// Test Google reading against fake-gcs-server - Purpose: Writing is refused by that emulator
#[test]
fn google_read_on_the_emulator() {
    // Conditional block: switched off - Purpose: Skip
    if enabled() {
        // Seed the store - Purpose: Through the emulator's own interface
        assert!(seed("gs", "ptbm-emulator-test"), "the Google emulator could not be seeded");
        // Map from the store and print - Purpose: Read through the adapter
        let (code, output, error) = run_program(&["map", "--pipeline", "gs://ptbm-emulator-test/pipeline.yaml", "--environment", "gs://ptbm-emulator-test/environment.yaml"]);
        // Check the report - Purpose: The inputs were read
        assert!(code == 1 && output.contains("training/train"), "{code} {error}");
    }
}
