// Import the scanned address - Purpose: Endpoints are stored redacted
use crate::address_scanning::ScannedAddress;
// Import ordered sets - Purpose: Deterministic order without repeats
use std::collections::BTreeSet;

// Define the constant called PIPELINE_GRAPH_MAXIMUM_STEPS - Purpose: Bound the work
pub const PIPELINE_GRAPH_MAXIMUM_STEPS: usize = 5_000;
// Define the constant called PIPELINE_GRAPH_MAXIMUM_HOPS - Purpose: Bound the work
pub const PIPELINE_GRAPH_MAXIMUM_HOPS: usize = 20_000;

// Define the structure called CredentialUse - Purpose: A declared reference, never a value
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CredentialUse {
    // Field holding the reference name - Purpose: Matched against the environment
    pub reference: String,
    // Field holding the declared kind - Purpose: long_lived, short_lived or unknown
    pub kind: String,
    // Field holding the provider the key belongs to when known - Purpose: Find keys held far from home
    pub provider: Option<String>,
}

// Define the structure called Step - Purpose: One link of the chain
#[derive(Debug, Clone, Default)]
pub struct Step {
    // Field holding the name - Purpose: Matched against the environment
    pub name: String,
    // Field holding credential uses - Purpose: Sorted and unique
    pub credentials: BTreeSet<CredentialUse>,
    // Field holding redacted endpoints - Purpose: Sorted and unique
    pub endpoints: BTreeSet<ScannedAddress>,
    // Field holding whether a secret was written into the step - Purpose: Raise a literal secret flag
    pub has_literal_secret: bool,
}

// Define the structure called DataHop - Purpose: Data passing from one step to another
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DataHop {
    // Field holding the producer - Purpose: Where the data starts
    pub from: String,
    // Field holding the consumer - Purpose: Where the data ends
    pub to: String,
    // Field holding the declared scheme - Purpose: Transport check
    pub scheme: Option<String>,
    // Field holding declared credential references - Purpose: Keys named on the hop
    pub credential_references: BTreeSet<String>,
    // Field holding the volume in thousandths of a gigabyte - Purpose: Cost arithmetic without fractions
    pub milli_gigabytes: Option<u64>,
    // Field holding whether the data is a stored artifact - Purpose: Artifacts pass through the artifact store
    pub is_artifact: bool,
    // Field holding the address the data passes through when imported - Purpose: The consumer reads from there
    pub through: Option<String>,
}

// Define the structure called PipelineGraph - Purpose: The shared result of every reader
#[derive(Debug, Clone, Default)]
pub struct PipelineGraph {
    // Field holding the format name - Purpose: Reported
    pub format: String,
    // Field holding the steps - Purpose: Sorted by the mapper
    pub steps: Vec<Step>,
    // Field holding the hops - Purpose: Data movement between steps
    pub hops: Vec<DataHop>,
    // Field holding the default artifact store - Purpose: Used when the environment names none
    pub artifact_store: Option<String>,
}
