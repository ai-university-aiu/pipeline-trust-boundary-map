// Import the runner - Purpose: Run each case through the published command line
use pipeline_trust_boundary_map::command_line::command_line_execute;
// Import the real storage - Purpose: Cases use real files
use pipeline_trust_boundary_map::storage::LocalStorage;

// Test every conformance case byte for byte - Purpose: Any library in any language must give the same answers
#[test]
fn every_conformance_case_matches_exactly() {
    // Count the cases - Purpose: An empty folder must not pass
    let mut count = 0;
    // Loop block: each case folder - Purpose: Run it
    for entry in std::fs::read_dir("conformance/cases").unwrap() {
        // Name the folder - Purpose: Read its three files
        let folder = entry.unwrap().path();
        // Define reading one file - Purpose: Short form
        let read = |name: &str| std::fs::read_to_string(folder.join(name)).unwrap();
        // Read the arguments, one per line - Purpose: No shell quoting
        let arguments: Vec<String> = read("arguments.txt").lines().map(str::to_string).collect();
        // Run it - Purpose: Behaviour under test
        let outcome = command_line_execute(&arguments, &LocalStorage);
        // Check the exit code - Purpose: Published contract
        assert_eq!(outcome.exit_code.to_string(), read("expected_exit_code.txt").trim(), "{folder:?} {}", outcome.standard_error);
        // Check the bytes of the report or message - Purpose: Determinism
        assert_eq!(outcome.standard_output + &outcome.standard_error, read("expected_output.txt"), "{folder:?}");
        // Count it - Purpose: See that cases ran
        count += 1;
    }
    // Require the full set - Purpose: A lost case must be noticed
    assert_eq!(count, 12);
}
