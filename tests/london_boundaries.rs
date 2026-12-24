// Import the runner - Purpose: Drive the command line with stand-ins
use pipeline_trust_boundary_map::command_line::command_line_execute;
// Import the error type - Purpose: The stand-in returns it
use pipeline_trust_boundary_map::error_model::ToolError;
// Import the storage trait - Purpose: The collaborator being replaced
use pipeline_trust_boundary_map::storage::Storage;
// Import the cell - Purpose: Record calls behind a shared reference
use std::cell::RefCell;

// Define the structure called RecordingStorage - Purpose: A stand-in that records every call
struct RecordingStorage {
    // Field holding the calls - Purpose: Assert the order of use
    calls: RefCell<Vec<String>>,
    // Field holding whether writes fail - Purpose: Simulate a refusing store
    refuse_write: bool,
}

// Implement the trait - Purpose: Answer from memory
impl Storage for RecordingStorage {
    // Define reading - Purpose: Serve canned documents by name
    fn storage_read(&self, location: &str) -> Result<Vec<u8>, ToolError> {
        // Record the call - Purpose: Assert it later
        self.calls.borrow_mut().push(format!("read {location}"));
        // Choose the document - Purpose: Two canned inputs
        Ok(match location {
            // The pipeline - Purpose: One step only
            "memory://pipeline" => br#"{"format":"neutral_step_graph","schema_version":1,"steps":[{"name":"extract"}],"hops":[]}"#.to_vec(),
            // The environment - Purpose: The step is mapped
            _ => br#"{"schema_version":1,"zones":[{"name":"east","provider":"p"}],"steps":{"extract":"east"}}"#.to_vec(),
        })
    }

    // Define writing - Purpose: Record and maybe refuse
    fn storage_write(&self, location: &str, _bytes: &[u8]) -> Result<(), ToolError> {
        // Record the call - Purpose: Assert it later
        self.calls.borrow_mut().push(format!("write {location}"));
        // Conditional block: refuse - Purpose: Simulate an unwritable location
        if self.refuse_write {
            // Return the failure - Purpose: The command must report code three
            return Err(ToolError::error_model_location("refused"));
        }
        // Accept - Purpose: Success
        Ok(())
    }
}

// Define run with a storage - Purpose: One command with an output location
fn run(storage: &RecordingStorage) -> (i32, String) {
    // Build the words - Purpose: A map with output
    let words: Vec<String> = ["map", "--pipeline", "memory://pipeline", "--environment", "memory://environment", "--output", "memory://report"].iter().map(|word| word.to_string()).collect();
    // Execute - Purpose: Behaviour under test
    let outcome = command_line_execute(&words, storage);
    // Return code and output - Purpose: Assertions
    (outcome.exit_code, outcome.standard_output)
}

// Test that the command reads both inputs then writes - Purpose: The collaboration order
#[test]
fn map_reads_both_inputs_then_writes_the_report() {
    // Build the stand-in - Purpose: Writes succeed
    let storage = RecordingStorage { calls: RefCell::new(Vec::new()), refuse_write: false };
    // Check code and silence - Purpose: Output went to the location
    assert_eq!(run(&storage), (0, String::new()));
    // Check the calls - Purpose: Exactly three in order
    assert_eq!(*storage.calls.borrow(), vec!["read memory://pipeline", "read memory://environment", "write memory://report"]);
}

// Test that a refused write is code three - Purpose: A lost report is not success
#[test]
fn refused_write_is_a_location_error() {
    // Build the stand-in - Purpose: Writes fail
    let storage = RecordingStorage { calls: RefCell::new(Vec::new()), refuse_write: true };
    // Check the code - Purpose: Published contract
    assert_eq!(run(&storage).0, 3);
}

// Test that cloud addresses split correctly - Purpose: The adapter must pick the right store
#[cfg(feature = "cloud_storage")]
#[test]
fn cloud_addresses_split_into_their_parts() {
    // Import the parser - Purpose: Only built with the feature
    use pipeline_trust_boundary_map::cloud_storage::cloud_storage_parse;
    // Parse an Azure address with an account - Purpose: The long form
    let parsed = cloud_storage_parse("abfss://data@myaccount.dfs.core.windows.net/a/b.json").unwrap();
    // Check the parts - Purpose: Container, account and path
    assert_eq!((parsed.container.as_str(), parsed.account.as_str(), parsed.path.as_str()), ("data", "myaccount", "a/b.json"));
    // Loop block: unusable forms - Purpose: Each is refused
    for bad in ["s3://bucket", "s3://bucket/a/../b", "gs:///x", "s3://user@bucket/x", "http://host/x"] {
        // Check the refusal - Purpose: Location error
        assert!(cloud_storage_parse(bad).is_err(), "{bad}");
    }
}
