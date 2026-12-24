// Import the parsing helper - Purpose: Strict reading
use crate::document_parsing::document_parsing_typed;
// Import the error type - Purpose: Refuse bad environments
use crate::error_model::ToolError;
// Import the derive - Purpose: Strict reading
use serde::Deserialize;
// Import ordered maps - Purpose: Deterministic order
use std::collections::{BTreeMap, BTreeSet};

// Define the structure called Environment - Purpose: The user's map of the world
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    // Field holding the version - Purpose: Only version one exists
    pub schema_version: u64,
    // Field holding the zones - Purpose: Named places
    pub zones: Vec<Zone>,
    // Field holding the step map - Purpose: Step name to zone name
    pub steps: BTreeMap<String, String>,
    // Field holding address prefixes - Purpose: Place data stores and services
    #[serde(default)]
    pub locations: Vec<PlacedPrefix>,
    // Field holding credential facts - Purpose: Say which keys are short lived
    #[serde(default)]
    pub credentials: Vec<CredentialFact>,
    // Field holding transports - Purpose: Declare schemes between zones
    #[serde(default)]
    pub transports: Vec<Transport>,
    // Field holding the artifact store - Purpose: Overrides the pipeline's own
    pub artifact_store: Option<String>,
}

// Define the structure called Zone - Purpose: One place with one owner
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    // Field holding the name - Purpose: Referred to elsewhere
    pub name: String,
    // Field holding the provider - Purpose: Find keys held far from home
    pub provider: String,
}

// Define the structure called PlacedPrefix - Purpose: One address prefix in one zone
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacedPrefix {
    // Field holding the prefix - Purpose: Longest match wins
    pub prefix: String,
    // Field holding the zone - Purpose: Where it lives
    pub zone: String,
}

// Define the structure called CredentialFact - Purpose: What the user knows about one key
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialFact {
    // Field holding the reference - Purpose: Matches the pipeline name
    pub reference: String,
    // Field holding the kind - Purpose: long_lived or short_lived
    pub kind: Option<String>,
    // Field holding the provider - Purpose: Where the key belongs
    pub provider: Option<String>,
}

// Define the structure called Transport - Purpose: The scheme between two zones
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transport {
    // Field holding the source zone - Purpose: Direction matters
    pub from_zone: String,
    // Field holding the destination zone - Purpose: Direction matters
    pub to_zone: String,
    // Field holding the scheme - Purpose: Transport check
    pub scheme: String,
}

// Define environment_file_parse with bytes - Purpose: Read and cross check the environment
pub fn environment_file_parse(bytes: &[u8]) -> Result<Environment, ToolError> {
    // Read strictly - Purpose: Unknown fields are refused
    let environment: Environment = document_parsing_typed(bytes, "environment file")?;
    // Collect the zone names - Purpose: References must resolve
    let zones: BTreeSet<&str> = environment.zones.iter().map(|zone| zone.name.as_str()).collect();
    // Check that every zone reference resolves - Purpose: A typo must not hide a crossing
    let resolved = environment.steps.values().chain(environment.locations.iter().map(|place| &place.zone)).chain(environment.transports.iter().flat_map(|transport| [&transport.from_zone, &transport.to_zone])).all(|zone| zones.contains(zone.as_str()));
    // Check the kinds - Purpose: A typo must not soften a flag
    let kinds = environment.credentials.iter().all(|fact| fact.kind.as_deref().is_none_or(|kind| kind == "long_lived" || kind == "short_lived"));
    // Check the prefixes - Purpose: Every prefix is an address
    let prefixes = environment.locations.iter().map(|place| place.prefix.as_str()).chain(environment.artifact_store.as_deref()).all(|text| text.contains("://"));
    // Conditional block: any check failed - Purpose: Refuse the file
    if environment.schema_version != 1 || zones.len() != environment.zones.len() || !resolved || !kinds || !prefixes {
        // Return the refusal - Purpose: Name what is checked
        return Err(ToolError::error_model_schema("environment file: schema_version must be 1, zone names unique, every zone reference declared, every kind long_lived or short_lived, and every prefix and artifact store an address"));
    }
    // Return it - Purpose: Done
    Ok(environment)
}
