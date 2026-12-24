// Import the runner - Purpose: Drive whole commands with real files
use pipeline_trust_boundary_map::command_line::{command_line_execute, CommandOutcome};
// Import the real storage - Purpose: Chicago School tests use real parts
use pipeline_trust_boundary_map::storage::LocalStorage;
// Import the JSON value - Purpose: Inspect reports
use serde_json::{json, Value};

// Define write_temporary with a name and text - Purpose: Make a real input file
fn write_temporary(name: &str, text: &str) -> String {
    // Build a folder for this process - Purpose: Tests must not collide
    let folder = std::env::temp_dir().join(format!("pipeline_trust_boundary_map_{}", std::process::id()));
    // Create it - Purpose: It may not exist yet
    std::fs::create_dir_all(&folder).unwrap();
    // Build the path - Purpose: One file per name
    let path = folder.join(name);
    // Write the file - Purpose: The command reads it back
    std::fs::write(&path, text).unwrap();
    // Return the path text - Purpose: Commands take text
    path.to_string_lossy().to_string()
}

// Define run with words - Purpose: Execute one command
fn run(words: &[&str]) -> CommandOutcome {
    // Turn the words into owned text - Purpose: The runner takes owned arguments
    let arguments: Vec<String> = words.iter().map(|word| word.to_string()).collect();
    // Execute with real files - Purpose: No stand-in
    command_line_execute(&arguments, &LocalStorage)
}

// Define map_texts with a tag, a pipeline and an environment - Purpose: Map two documents and parse the report
fn map_texts(tag: &str, pipeline: &str, environment: &str) -> (i32, Value, String) {
    // Write the pipeline - Purpose: Real input
    let pipeline_path = write_temporary(&format!("{tag}_pipeline"), pipeline);
    // Write the environment - Purpose: Real input
    let environment_path = write_temporary(&format!("{tag}_environment"), environment);
    // Run the map command - Purpose: The behaviour under test
    let outcome = run(&["map", "--pipeline", &pipeline_path, "--environment", &environment_path]);
    // Return the code, report and error - Purpose: Assertions need all three
    (outcome.exit_code, serde_json::from_str(&outcome.standard_output).unwrap_or(Value::Null), outcome.standard_error)
}

// Define codes with a report - Purpose: List the flag codes
fn codes(report: &Value) -> Vec<String> {
    // Collect each code - Purpose: Tests compare codes
    report["flags"].as_array().map(|flags| flags.iter().map(|flag| flag["code"].as_str().unwrap().to_string()).collect()).unwrap_or_default()
}

// Define two_zones - Purpose: A common environment
fn two_zones() -> String {
    // Return the text - Purpose: Two providers
    json!({"schema_version":1,"zones":[{"name":"east","provider":"amazon_web_services"},{"name":"west","provider":"google_cloud"}],"steps":{"extract":"east","train":"west"}}).to_string()
}

// Define graph with a scheme and credentials - Purpose: A two step graph
fn graph(scheme: Value, credentials: Value) -> String {
    // Return the text - Purpose: One hop
    json!({"format":"neutral_step_graph","schema_version":1,"steps":[{"name":"extract","credentials":credentials},{"name":"train"}],"hops":[{"from":"extract","to":"train","scheme":scheme}]}).to_string()
}

// Test that an encrypted crossing without keys passes - Purpose: A clean design must not be flagged
#[test]
fn encrypted_crossing_without_keys_is_clean() {
    // Map it - Purpose: Behaviour under test
    let (code, report, error) = map_texts("clean", &graph(json!("https"), json!([])), &two_zones());
    // Check the code - Purpose: No flag
    assert_eq!(code, 0, "{error}");
    // Check the crossing - Purpose: The hop is still listed as crossing
    assert_eq!(report["hops"][0]["crossing"], json!(true));
}

// Test that plain transport and a long key are flagged - Purpose: The two headline flags
#[test]
fn plain_transport_and_long_lived_key_are_flagged() {
    // Map it - Purpose: Behaviour under test
    let (code, report, _) = map_texts("flagged", &graph(json!("http"), json!([{"reference":"key_one","kind":"long_lived"}])), &two_zones());
    // Check the code - Purpose: Findings give one
    assert_eq!(code, 1);
    // Check the codes - Purpose: Both planted faults
    assert_eq!(codes(&report), vec!["long_lived_credential", "plain_transport"]);
}

// Test that an undeclared transport fails closed - Purpose: Silence is not safety
#[test]
fn undeclared_transport_is_flagged_and_a_declared_one_is_not() {
    // Map without a scheme - Purpose: Nothing declares it
    let (code, report, _) = map_texts("undeclared", &graph(Value::Null, json!([])), &two_zones());
    // Check the flag - Purpose: Fail closed
    assert_eq!((code, codes(&report)), (1, vec!["undeclared_transport".to_string()]));
    // Add a transport to the environment - Purpose: Declaring it clears the flag
    let mut environment: Value = serde_json::from_str(&two_zones()).unwrap();
    // Declare the pair - Purpose: The environment supplies the scheme
    environment["transports"] = json!([{"from_zone":"east","to_zone":"west","scheme":"https"}]);
    // Map again - Purpose: Behaviour under test
    let (code, _, _) = map_texts("declared", &graph(Value::Null, json!([])), &environment.to_string());
    // Check it passes - Purpose: The scheme is now known
    assert_eq!(code, 0);
}

// Test that an unmapped step fails - Purpose: An out of date environment must not pass
#[test]
fn unmapped_step_is_flagged() {
    // Drop one mapping - Purpose: Plant the fault
    let mut environment: Value = serde_json::from_str(&two_zones()).unwrap();
    // Remove train and add a stale name - Purpose: Both guards
    environment["steps"] = json!({"extract":"east","gone":"west"});
    // Map it - Purpose: Behaviour under test
    let (code, report, _) = map_texts("unmapped", &graph(json!("https"), json!([])), &environment.to_string());
    // Check the flag - Purpose: Fail closed
    assert_eq!((code, codes(&report)), (1, vec!["unmapped_step".to_string()]));
    // Check the warning - Purpose: The stale name is reported
    assert!(report["warnings"][0].as_str().unwrap().contains("gone"));
}

// Define kubeflow_text - Purpose: A small compiled Kubeflow definition with a platform secret
fn kubeflow_text() -> &'static str {
    // Return the text - Purpose: Two documents as the compiler writes them
    include_str!("../conformance/inputs/pipeline_kubeflow.yaml")
}

// Test the Kubeflow reader end to end - Purpose: Sub-pipelines, loops, secrets and the artifact store
#[test]
fn kubeflow_definition_yields_hops_and_flags() {
    // Map it - Purpose: Behaviour under test
    let (code, report, error) = map_texts("kubeflow", kubeflow_text(), include_str!("../conformance/inputs/environment_kubeflow.yaml"));
    // Check the code - Purpose: Planted faults
    assert_eq!(code, 1, "{error}");
    // Render the hops - Purpose: Compare compactly
    let hops: Vec<String> = report["hops"].as_array().unwrap().iter().map(|hop| format!("{}>{}:{}", hop["from"].as_str().unwrap(), hop["to"].as_str().unwrap(), hop["crossing"])).collect();
    // The data hop into the sub-pipeline - Purpose: Component inputs resolve to the real producer
    assert!(hops.contains(&"extract>training/train:true".to_string()), "{hops:?}");
    // The hop out of the sub-pipeline - Purpose: Sub-pipeline outputs resolve to the real producer
    assert!(hops.contains(&"training/train>publish:true".to_string()), "{hops:?}");
    // The secret reaches the other provider - Purpose: A key for one provider held in another
    assert!(hops.contains(&"training/train>provider:amazon_web_services:true".to_string()), "{hops:?}");
    // The artifact store is a place of its own - Purpose: A producer writes to it across a boundary
    assert!(hops.contains(&"extract>gs://example-pipeline-root/runs:true".to_string()), "{hops:?}");
    // The plain address is found - Purpose: Endpoints come from arguments
    assert!(codes(&report).contains(&"plain_transport".to_string()));
}

// Test that secrets never reach the output - Purpose: A report must be safe to share
#[test]
fn secret_values_are_never_printed() {
    // Plant three secret shapes - Purpose: Address password, key identifier and token query
    let pipeline = json!({"format":"neutral_step_graph","schema_version":1,"steps":[{"name":"extract","endpoints":["http://reader:hunterTwo99@host.example/data?token=tokenSecret77","https://host.example/AKIAABCDEFGHIJKLMNOP"]},{"name":"train"}],"hops":[]}).to_string();
    // Map it - Purpose: Behaviour under test
    let (code, report, error) = map_texts("secret", &pipeline, &two_zones());
    // Check the flag - Purpose: Literal secrets are found
    assert!(codes(&report).contains(&"literal_secret".to_string()), "{code} {error}");
    // Check nothing leaked - Purpose: No planted value appears
    for planted in ["hunterTwo99", "tokenSecret77", "AKIAABCDEFGHIJKLMNOP"] {
        // Search the whole report - Purpose: Any field would be a leak
        assert!(!report.to_string().contains(planted) && !error.contains(planted), "{planted}");
    }
}

// Test that bad inputs are refused - Purpose: Exit codes two and three
#[test]
fn bad_inputs_are_refused_with_the_published_codes() {
    // List the bad pipelines - Purpose: Each must be a schema error
    let bad = [
        // A repeated JSON key - Purpose: Must be refused
        ("duplicate_json", "{\"format\":\"neutral_step_graph\",\"format\":\"neutral_step_graph\",\"schema_version\":1,\"steps\":[],\"hops\":[]}"),
        // A repeated YAML key - Purpose: Must be refused
        ("duplicate_yaml", "format: neutral_step_graph\nschema_version: 1\nsteps: []\nsteps: []\nhops: []\n"),
        // A YAML alias - Purpose: Must be refused
        ("alias", "format: neutral_step_graph\nschema_version: 1\nsteps: &a []\nhops: *a\n"),
        // An unsupported format - Purpose: Must be refused
        ("argo", "apiVersion: argoproj.io/v1alpha1\nkind: Workflow\n"),
        // A hop to nowhere - Purpose: Must be refused
        ("unknown_hop_step", "format: neutral_step_graph\nschema_version: 1\nsteps: [{name: extract}]\nhops: [{from: extract, to: nowhere}]\n"),
        // A field the format lacks - Purpose: Must be refused
        ("unknown_field", "format: neutral_step_graph\nschema_version: 1\nsteps: []\nhops: []\nextra: 1\n"),
        // A graph that checks nothing - Purpose: Must be refused
        ("empty_steps", "format: neutral_step_graph\nschema_version: 1\nsteps: []\nhops: []\n"),
    ];
    // Loop over them - Purpose: One check for all
    for (tag, text) in bad {
        // Map it - Purpose: Behaviour under test
        let (code, _, error) = map_texts(tag, text, &two_zones());
        // Check the code - Purpose: Configuration or schema error
        assert_eq!(code, 2, "{tag} {error}");
    }
    // Deep nesting is refused without a crash - Purpose: Bounded recursion
    let (code, _, _) = map_texts("deep", &format!("{}{}", "[".repeat(100_000), "]".repeat(100_000)), &two_zones());
    // Check the code - Purpose: Refused
    assert_eq!(code, 2);
    // A missing file is unreadable - Purpose: Exit code three
    assert_eq!(run(&["map", "--pipeline", "/nonexistent/x", "--environment", "/nonexistent/y"]).exit_code, 3);
    // An oversized file is unreadable - Purpose: The size limit
    let (code, _, _) = map_texts("large", &" ".repeat(9 * 1024 * 1024), &two_zones());
    // Check the code - Purpose: Refused before parsing
    assert_eq!(code, 3);
    // A cloud address needs the feature in the default build - Purpose: Clear refusal
    if cfg!(not(feature = "cloud_storage")) {
        // Check the code - Purpose: Unreadable location
        assert_eq!(run(&["map", "--pipeline", "s3://a/b", "--environment", "s3://a/c"]).exit_code, 3);
    }
}

// Test the policy - Purpose: Waivers, expiry, forbidden pairs and protected codes
#[test]
fn policy_waives_until_expiry_and_protects_core_codes() {
    // Write the inputs - Purpose: One plain hop
    let pipeline = write_temporary("policy_pipeline", &graph(json!("http"), json!([])));
    // Write the environment - Purpose: Two zones
    let environment = write_temporary("policy_environment", &two_zones());
    // Write a waiver - Purpose: It expires at the end of the year
    let waiver = write_temporary("policy_waiver", &json!({"schema_version":1,"waivers":[{"code":"plain_transport","source":"extract","destination":"train","reason":"test","owner":"platform","expires":"2026-12-31"}]}).to_string());
    // Run on the last valid day - Purpose: The waiver still holds
    let held = run(&["check", "--pipeline", &pipeline, "--environment", &environment, "--policy", &waiver, "--as_of_date", "2026-12-31"]);
    // Check it passes - Purpose: Waived
    assert_eq!(held.exit_code, 0, "{}", held.standard_error);
    // Run the next day - Purpose: The waiver is void
    let expired = run(&["check", "--pipeline", &pipeline, "--environment", &environment, "--policy", &waiver, "--as_of_date", "2027-01-01"]);
    // Check it fails - Purpose: Expired
    assert_eq!(expired.exit_code, 1);
    // Forbid the pair - Purpose: A policy can add a flag
    let forbid = write_temporary("policy_forbid", &json!({"schema_version":1,"forbidden_crossings":[{"from_zone":"east","to_zone":"west"}],"additional_encrypted_schemes":["http"]}).to_string());
    // Run it - Purpose: Behaviour under test
    let forbidden = run(&["check", "--pipeline", &pipeline, "--environment", &environment, "--policy", &forbid]);
    // Check only the new flag - Purpose: The added scheme cleared the plain flag
    assert_eq!(codes(&serde_json::from_str(&forbidden.standard_output).unwrap()), vec!["forbidden_crossing"]);
    // Try to ignore a protected code - Purpose: Unmapped steps may never be ignored
    let protected = write_temporary("policy_protected", &json!({"schema_version":1,"ignored_flag_codes":["unmapped_step"]}).to_string());
    // Check the refusal - Purpose: Configuration error
    assert_eq!(run(&["check", "--pipeline", &pipeline, "--environment", &environment, "--policy", &protected]).exit_code, 2);
    // An impossible date is refused - Purpose: A typo must not extend a waiver
    assert_eq!(run(&["check", "--pipeline", &pipeline, "--environment", &environment, "--policy", &waiver, "--as_of_date", "2026-02-30"]).exit_code, 2);
}

// Test the cost command - Purpose: Known prices give exact money and unknown ones say so
#[test]
fn cost_uses_supplied_prices_and_marks_unknown() {
    // Make a report - Purpose: Cost reads a saved report
    let (_, report, _) = map_texts("cost_map", &graph(json!("https"), json!([])), &two_zones());
    // Save it - Purpose: Input of the cost command
    let saved = write_temporary("cost_report", &report.to_string());
    // Write prices with a volume - Purpose: Both facts known
    let prices = write_temporary("cost_prices", &json!({"schema_version":1,"currency":"USD","prices":[{"from_zone":"east","to_zone":"west","price_per_gigabyte":0.09}],"volumes":[{"from":"extract","to":"train","gigabytes_per_run":12.5}]}).to_string());
    // Run it - Purpose: Behaviour under test
    let priced: Value = serde_json::from_str(&run(&["cost", "--report", &saved, "--prices", &prices]).standard_output).unwrap();
    // Check the money - Purpose: Twelve and a half times nine cents
    assert_eq!((&priced["known_total_per_run"], &priced["total_is_complete"]), (&json!("1.125000"), &json!(true)));
    // Write prices without a volume - Purpose: Unknown must show
    let empty = write_temporary("cost_empty", &json!({"schema_version":1,"currency":"USD","prices":[]}).to_string());
    // Run it - Purpose: Behaviour under test
    let unknown: Value = serde_json::from_str(&run(&["cost", "--report", &saved, "--prices", &empty]).standard_output).unwrap();
    // Check it says unknown - Purpose: Never zero by default
    assert_eq!((&unknown["crossings"][0]["cost_per_run"], &unknown["total_is_complete"]), (&json!("unknown"), &json!(false)));
}

// Test that a templated host is not silently skipped - Purpose: Fail closed on addresses built at run time
#[test]
fn a_templated_host_is_reported_as_unresolved() {
    // Plant a script that builds an address - Purpose: The host is unknown
    let pipeline = json!({"root":{"dag":{"tasks":{"extract":{"componentRef":{"name":"c"}}}}},"components":{"c":{"executorLabel":"e"}},"deploymentSpec":{"executors":{"e":{"container":{"image":"i","args":["send(f'http://{host}/x')"]}}}}}).to_string();
    // Map it - Purpose: Behaviour under test
    let (code, report, error) = map_texts("templated", &pipeline, &two_zones());
    // Check the flags - Purpose: Unplaced and plain
    assert_eq!((code, codes(&report)), (1, vec!["plain_transport".to_string(), "unmapped_location".to_string()]), "{error}");
}

// Test that an import address chosen at run time is flagged - Purpose: Unknown origins must not pass
#[test]
fn a_run_time_import_address_is_flagged() {
    // Build an importer with a parameter address - Purpose: Nothing declares where data comes from
    let pipeline = json!({"root":{"dag":{"tasks":{"extract":{"componentRef":{"name":"c"}}}}},"components":{"c":{"executorLabel":"e"}},"deploymentSpec":{"executors":{"e":{"importer":{"artifactUri":{"runtimeParameter":"source"}}}}}}).to_string();
    // Map it - Purpose: Behaviour under test
    let (code, report, error) = map_texts("run_time_import", &pipeline, &two_zones());
    // Check the flag - Purpose: Fail closed
    assert_eq!((code, codes(&report)), (1, vec!["undeclared_transport".to_string(), "unmapped_location".to_string()]), "{error}");
}

// Test that hostile inputs stay bounded - Purpose: No crash and no runaway time
#[test]
fn hostile_inputs_are_bounded() {
    // Deep YAML flow lists - Purpose: Bounded recursion
    assert_eq!(map_texts("yaml_flow", &format!("a: {}{}", "[".repeat(50_000), "]".repeat(50_000)), &two_zones()).0, 2);
    // Deep YAML block lists - Purpose: Bounded recursion
    assert_eq!(map_texts("yaml_block", &format!("{}x", "- ".repeat(50_000)), &two_zones()).0, 2);
    // A text full of address markers - Purpose: Scanning must not take quadratic time
    let pipeline = json!({"root":{"dag":{"tasks":{"extract":{"componentRef":{"name":"c"}}}}},"components":{"c":{"executorLabel":"e"}},"deploymentSpec":{"executors":{"e":{"container":{"image":"i","args":["a://b".repeat(400_000)]}}}}}).to_string();
    // Note the start - Purpose: Time the run
    let start = std::time::Instant::now();
    // Map it - Purpose: Behaviour under test
    let (code, _, _) = map_texts("markers", &pipeline, &two_zones());
    // Check it finished quickly with a defined code - Purpose: Bounded work
    assert!((code == 1 || code == 2) && start.elapsed().as_secs() < 20, "{code}");
    // An artifact store without a scheme is refused - Purpose: A typo must not become an address
    let environment = json!({"schema_version":1,"zones":[],"steps":{},"artifact_store":"bucket"}).to_string();
    // Check the refusal - Purpose: Configuration error
    assert_eq!(map_texts("store_typo", &graph(json!("https"), json!([])), &environment).0, 2);
}

// Test that malformed credentials in addresses never leak - Purpose: Passwords holding separators or nested addresses
#[test]
fn awkward_passwords_are_never_printed() {
    // List the awkward addresses - Purpose: Slash, question mark, comma, nested and digit forms
    let planted = ["http://reader:zzPlant/Ab@host.example/x", "http://reader:zzPlant?Ab@host.example/x", "http://reader:zzPlant,Ab@host.example/x", "https://proxy.example/http://reader:zzPlant@host.example/x", "http://reader:998877/zzPlant@host.example/x"];
    // Loop block: each address - Purpose: Same check
    for address in planted {
        // Put it in a container argument - Purpose: The free text path
        let pipeline = json!({"root":{"dag":{"tasks":{"extract":{"componentRef":{"name":"c"}}}}},"components":{"c":{"executorLabel":"e"}},"deploymentSpec":{"executors":{"e":{"container":{"image":"i","args":[address]}}}}}).to_string();
        // Map it - Purpose: Behaviour under test
        let (_, report, error) = map_texts("awkward", &pipeline, &two_zones());
        // Check nothing leaked - Purpose: Neither the password nor the digits
        assert!(!report.is_null() && !report.to_string().contains("zzPlant") && !report.to_string().contains("998877") && !error.contains("zzPlant"), "{address} {report}");
    }
}
