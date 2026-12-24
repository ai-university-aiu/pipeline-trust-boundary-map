// Import the address helpers - Purpose: Redact endpoints
use crate::address_scanning::{address_scanning_has_key_shape, address_scanning_redact};
// Import the error type - Purpose: Refuse bad documents
use crate::error_model::ToolError;
// Import the graph model - Purpose: The result
use crate::pipeline_graph::{CredentialUse, DataHop, PipelineGraph, Step};
// Import the derive - Purpose: Strict reading
use serde::Deserialize;
// Import ordered sets - Purpose: Detect repeated names
use std::collections::BTreeSet;

// Define the structure called NeutralDocument - Purpose: The published shape
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NeutralDocument {
    // Field holding the format word - Purpose: Already checked by the dispatcher
    #[serde(rename = "format")]
    _format: String,
    // Field holding the version - Purpose: Only version one exists
    schema_version: u64,
    // Field holding the steps - Purpose: Required
    steps: Vec<NeutralStep>,
    // Field holding the hops - Purpose: Required
    hops: Vec<NeutralHop>,
}

// Define the structure called NeutralStep - Purpose: One declared step
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NeutralStep {
    // Field holding the name - Purpose: Required
    name: String,
    // Field holding credentials - Purpose: May be empty
    #[serde(default)]
    credentials: Vec<NeutralCredential>,
    // Field holding endpoints - Purpose: May be empty
    #[serde(default)]
    endpoints: Vec<String>,
}

// Define the structure called NeutralCredential - Purpose: One declared reference
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NeutralCredential {
    // Field holding the reference - Purpose: A name, never a value
    reference: String,
    // Field holding the kind - Purpose: Optional
    kind: Option<String>,
}

// Define the structure called NeutralHop - Purpose: One declared hop
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NeutralHop {
    // Field holding the source step - Purpose: Required
    from: String,
    // Field holding the destination step - Purpose: Required
    to: String,
    // Field holding the scheme - Purpose: Optional
    scheme: Option<String>,
    // Field holding references - Purpose: May be empty
    #[serde(default)]
    credential_references: Vec<String>,
    // Field holding the volume - Purpose: Optional
    gigabytes_per_run: Option<f64>,
}

// Define neutral_graph_reference with a name - Purpose: A reference that looks like a key must not be printed
pub fn neutral_graph_reference(name: &str) -> (String, bool) {
    // Choose by shape - Purpose: Redact and remember
    if address_scanning_has_key_shape(name) { ("REDACTED".to_string(), true) } else { (name.to_string(), false) }
}

// Define neutral_graph_thousandths with a number - Purpose: Turn a volume into a whole number
pub fn neutral_graph_thousandths(value: f64) -> Result<u64, ToolError> {
    // Conditional block: negative or absurd - Purpose: Refuse nonsense
    if !(0.0..=1.0e12).contains(&value) {
        // Return the refusal - Purpose: Name the fault
        return Err(ToolError::error_model_schema("a volume must be between zero and one million million gigabytes"));
    }
    // Scale and round - Purpose: Exact arithmetic later
    Ok((value * 1000.0).round() as u64)
}

// Define neutral_graph_read with a value - Purpose: Build the graph
pub fn neutral_graph_read(value: serde_json::Value) -> Result<PipelineGraph, ToolError> {
    // Convert strictly - Purpose: Unknown fields are refused
    let document: NeutralDocument = serde_json::from_value(value).map_err(|error| ToolError::error_model_schema(format!("neutral step graph: {}", crate::document_parsing::document_parsing_safe_reason(&error.to_string()))))?;
    // Conditional block: wrong version or no steps - Purpose: An empty graph would pass while checking nothing
    if document.schema_version != 1 || document.steps.is_empty() {
        // Return the refusal - Purpose: Name the fault
        return Err(ToolError::error_model_schema("neutral step graph: schema_version must be 1 and steps must not be empty"));
    }
    // Create the graph - Purpose: Fill it below
    let mut graph = PipelineGraph { format: "neutral_step_graph".to_string(), ..PipelineGraph::default() };
    // Create the name set - Purpose: Names must be unique and known
    let mut names = BTreeSet::new();
    // Loop block: each step - Purpose: Convert it
    for declared in document.steps {
        // Conditional block: empty, key shaped or repeated name - Purpose: Names identify steps
        if declared.name.is_empty() || address_scanning_has_key_shape(&declared.name) || !names.insert(declared.name.clone()) {
            // Return the refusal - Purpose: The name is not echoed
            return Err(ToolError::error_model_schema("neutral step graph: a step name is empty, repeated, or looks like a key"));
        }
        // Start the step - Purpose: Name only
        let mut step = Step { name: declared.name, ..Step::default() };
        // Loop block: each credential - Purpose: Validate the kind
        for credential in declared.credentials {
            // Choose the kind - Purpose: Absent means unknown
            let kind = credential.kind.unwrap_or_else(|| "unknown".to_string());
            // Conditional block: not a known kind - Purpose: A typo must not soften a flag
            if !["long_lived", "short_lived", "unknown"].contains(&kind.as_str()) {
                // Return the refusal - Purpose: Name the allowed words
                return Err(ToolError::error_model_schema("neutral step graph: a credential kind must be long_lived, short_lived, or unknown"));
            }
            // Redact a key shaped reference - Purpose: Never print it
            let (reference, secret) = neutral_graph_reference(&credential.reference);
            // Remember a written secret - Purpose: Flag it
            step.has_literal_secret |= secret;
            // Keep the use - Purpose: Without provider because none is declared
            step.credentials.insert(CredentialUse { reference, kind, provider: None });
        }
        // Loop block: each endpoint - Purpose: Redact it
        for endpoint in declared.endpoints {
            // Conditional block: not an address - Purpose: Refuse rather than skip
            if !endpoint.contains("://") {
                // Return the refusal - Purpose: Name the fault
                return Err(ToolError::error_model_schema("neutral step graph: an endpoint must be an address with a scheme"));
            }
            // Redact it - Purpose: Safe to keep
            let scanned = address_scanning_redact(&endpoint);
            // Remember a written secret - Purpose: Flag it
            step.has_literal_secret |= scanned.carries_secret;
            // Keep it - Purpose: An endpoint of the step
            step.endpoints.insert(scanned);
        }
        // Keep the step - Purpose: Done
        graph.steps.push(step);
    }
    // Loop block: each hop - Purpose: Check the names
    for declared in document.hops {
        // Conditional block: an end names no step - Purpose: A typo must not drop a hop
        if !names.contains(&declared.from) || !names.contains(&declared.to) {
            // Return the refusal - Purpose: Name the fault
            return Err(ToolError::error_model_schema("neutral step graph: a hop names a step that is not declared"));
        }
        // Convert the volume - Purpose: Whole number
        let milli_gigabytes = declared.gigabytes_per_run.map(neutral_graph_thousandths).transpose()?;
        // Lower the scheme and drop any marker - Purpose: Users may write either form
        let scheme = declared.scheme.map(|text| text.trim_end_matches("://").to_ascii_lowercase());
        // Conditional block: the scheme is not a plain word - Purpose: A whole address here could leak a secret
        if scheme.as_ref().is_some_and(|text| text.is_empty() || !text.chars().all(|character| character.is_ascii_alphanumeric() || "+.-_".contains(character))) {
            // Return the refusal - Purpose: Name the fault
            return Err(ToolError::error_model_schema("neutral step graph: a scheme must be a single word such as https"));
        }
        // Redact the references - Purpose: Never print a key
        let credential_references = declared.credential_references.iter().map(|name| neutral_graph_reference(name).0).collect();
        // Keep the hop - Purpose: Done
        graph.hops.push(DataHop { from: declared.from, to: declared.to, scheme, credential_references, milli_gigabytes, is_artifact: false, through: None });
    }
    // Return the graph - Purpose: Done
    Ok(graph)
}
