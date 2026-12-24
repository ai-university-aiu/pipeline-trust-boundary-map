// Import the runner - Purpose: All logic lives in the library
use pipeline_trust_boundary_map::command_line::command_line_execute;
// Import the writing trait - Purpose: Write without panicking on a closed pipe
use std::io::Write;

// Define the entry point - Purpose: Connect the process to the library
fn main() {
    // Read the arguments - Purpose: Non text arguments are replaced, not crashed on
    let arguments: Vec<String> = std::env::args_os().skip(1).map(|word| word.to_string_lossy().to_string()).collect();
    // Choose the storage - Purpose: Cloud addresses need the optional feature
    #[cfg(not(feature = "cloud_storage"))]
    let storage = pipeline_trust_boundary_map::storage::LocalStorage;
    // Choose the storage with the feature - Purpose: Local and cloud
    #[cfg(feature = "cloud_storage")]
    let storage = pipeline_trust_boundary_map::cloud_storage::CloudStorage;
    // Run the command - Purpose: Collect the outcome
    let outcome = command_line_execute(&arguments, &storage);
    // Print the report - Purpose: A closed pipe is not a crash
    let written = std::io::stdout().write_all(outcome.standard_output.as_bytes()).and_then(|()| std::io::stdout().flush());
    // Print any message - Purpose: Errors go to standard error
    let _ = std::io::stderr().write_all(outcome.standard_error.as_bytes());
    // Exit with the code - Purpose: A report that could not be printed is unreadable output
    std::process::exit(if written.is_err() && outcome.exit_code == 0 { 3 } else { outcome.exit_code });
}
