// Import the runner - Purpose: Drive whole commands
use pipeline_trust_boundary_map::command_line::command_line_execute;
// Import the error type - Purpose: The stand-in trait needs it
use pipeline_trust_boundary_map::error_model::ToolError;
// Import the storage trait - Purpose: Serve generated documents
use pipeline_trust_boundary_map::storage::Storage;
// Import property testing - Purpose: Many generated cases
use proptest::prelude::*;
// Import the JSON helpers - Purpose: Build documents
use serde_json::{json, Value};

// Define the structure called Pair - Purpose: Hold the two generated documents
struct Pair(String, String);

// Implement the trait - Purpose: No files needed
impl Storage for Pair {
    // Define reading - Purpose: Serve by name
    fn storage_read(&self, location: &str) -> Result<Vec<u8>, ToolError> {
        // Choose the document - Purpose: Two names
        Ok(if location == "p" { self.0.clone() } else { self.1.clone() }.into_bytes())
    }
    // Define writing - Purpose: Unused here
    fn storage_write(&self, _location: &str, _bytes: &[u8]) -> Result<(), ToolError> {
        // Accept - Purpose: Unused
        Ok(())
    }
}

// Define report with hops and a zone chooser - Purpose: Map a generated four step graph
fn report(hops: &[(usize, usize)], zone_of: &[usize], secret: &str) -> (i32, String) {
    // Build the steps - Purpose: Each carries a password in an address
    let steps: Vec<Value> = (0..4).map(|number| json!({"name": format!("step_{number}"), "endpoints": [format!("http://user:{secret}@host.example/{number}")]})).collect();
    // Build the hops - Purpose: From the generated pairs
    let edges: Vec<Value> = hops.iter().map(|(from, to)| json!({"from": format!("step_{from}"), "to": format!("step_{to}"), "scheme": "http"})).collect();
    // Build the pipeline - Purpose: Neutral format
    let pipeline = json!({"format":"neutral_step_graph","schema_version":1,"steps":steps,"hops":edges}).to_string();
    // Build the zone map - Purpose: From the generated choice
    let map: serde_json::Map<String, Value> = (0..4).map(|number| (format!("step_{number}"), json!(format!("zone_{}", zone_of[number])))).collect();
    // Build the environment - Purpose: Two zones and the host located in the first
    let environment = json!({"schema_version":1,"zones":[{"name":"zone_0","provider":"a"},{"name":"zone_1","provider":"b"}],"steps":map,"locations":[{"prefix":"http://host.example","zone":"zone_0"}]}).to_string();
    // Build the words - Purpose: A map command
    let words: Vec<String> = ["map", "--pipeline", "p", "--environment", "e"].iter().map(|word| word.to_string()).collect();
    // Execute - Purpose: Behaviour under test
    let outcome = command_line_execute(&words, &Pair(pipeline, environment));
    // Return code and all output - Purpose: Assertions
    (outcome.exit_code, outcome.standard_output + &outcome.standard_error)
}

// Declare the properties - Purpose: Checked over many inputs
proptest! {
    // Test one zone and order independence and secrecy - Purpose: Three invariants from the plan
    #[test]
    fn invariants_hold(hops in prop::collection::vec((0usize..4, 0usize..4), 0..6), zones in prop::collection::vec(0usize..2, 4), secret in "Zq[a-zA-Z0-9]{12}") {
        // Map as generated - Purpose: Base case
        let (code, text) = report(&hops, &zones, &secret);
        // The run must succeed - Purpose: A failed run would make the other checks empty
        prop_assert!(code == 0 || code == 1, "{}", text);
        // No secret leaks - Purpose: Safety
        prop_assert!(!text.contains(&secret));
        // Reverse the hops - Purpose: Order must not matter
        let reversed: Vec<(usize, usize)> = hops.iter().rev().cloned().collect();
        // Compare bytes - Purpose: Determinism
        prop_assert_eq!(&report(&reversed, &zones, &secret).1, &text);
        // Put everything in one zone - Purpose: Nothing can cross
        let (_, one) = report(&hops, &[0, 0, 0, 0], &secret);
        // Check no crossing - Purpose: Invariant
        prop_assert!(!one.contains("\"crossing\": true"), "{}", one);
    }
}
