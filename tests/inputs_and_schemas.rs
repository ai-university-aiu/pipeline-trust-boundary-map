// Import the JSON value - Purpose: Validate documents
use serde_json::Value;

// Define load with a path - Purpose: Read JSON, or YAML through the strict parser
fn load(path: &std::path::Path) -> Value {
    // Parse with the tool's own parser - Purpose: Both formats
    pipeline_trust_boundary_map::document_parsing::document_parsing_parse(&std::fs::read(path).unwrap()).unwrap().remove(0)
}

// Define check with a schema name and a document - Purpose: Validate one against the other
fn check(schema: &str, document: &Value, label: &str) {
    // Load the schema - Purpose: Published file
    let schema = load(std::path::Path::new(&format!("schemas/{schema}.schema.json")));
    // Compile it - Purpose: A broken schema fails here
    let validator = jsonschema::validator_for(&schema).unwrap();
    // Collect the faults - Purpose: Readable failure
    let faults: Vec<String> = validator.iter_errors(document).map(|error| error.to_string()).collect();
    // Require none - Purpose: The document conforms
    assert!(faults.is_empty(), "{label}: {faults:?}");
}

// Test that inputs and outputs match the published schemas - Purpose: The contract is machine checkable
#[test]
fn shipped_inputs_and_outputs_match_their_schemas() {
    // Loop block: each input file - Purpose: Choose the schema by the file name
    for entry in std::fs::read_dir("conformance/inputs").unwrap() {
        // Name the file - Purpose: Its prefix says its kind
        let path = entry.unwrap().path();
        // Take the name - Purpose: Match on it
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        // Loop block: each kind - Purpose: Kubeflow definitions have their own external format
        for (prefix, schema) in [("neutral_", "neutral_step_graph"), ("environment_", "environment_file"), ("policy_", "policy_file"), ("prices_", "prices_file")] {
            // Conditional block: this kind - Purpose: Validate it
            if name.starts_with(prefix) {
                // Validate - Purpose: Conformance
                check(schema, &load(&path), &name);
            }
        }
    }
    // Loop block: each expected output - Purpose: Reports conform too
    for entry in std::fs::read_dir("conformance/cases").unwrap() {
        // Read the expected bytes - Purpose: Only JSON reports are checked
        let text = std::fs::read_to_string(entry.unwrap().path().join("expected_output.txt")).unwrap();
        // Conditional block: a JSON report - Purpose: Choose its schema
        if let Ok(report) = serde_json::from_str::<Value>(&text) {
            // Choose by the report name - Purpose: Two kinds
            let schema = if report["report_format"].as_str().unwrap().ends_with("cost_report") { "cost_report" } else { "hop_report" };
            // Validate - Purpose: Conformance
            check(schema, &report, &text);
        }
    }
}
