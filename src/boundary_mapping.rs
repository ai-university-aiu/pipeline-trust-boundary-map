// Import the address helpers - Purpose: Schemes and safe addresses
use crate::address_scanning::{address_scanning_redact, address_scanning_scheme};
// Import the environment - Purpose: Zones and facts
use crate::environment_file::Environment;
// Import the graph model - Purpose: The input
use crate::pipeline_graph::{CredentialUse, PipelineGraph, Step};
// Import the derives - Purpose: Reports are read back by the cost command
use serde::{Deserialize, Serialize};
// Import ordered collections - Purpose: Deterministic output
use std::collections::{BTreeMap, BTreeSet};

// Define the constant called BOUNDARY_MAPPING_NOTICE - Purpose: State the limit of the evidence in every report
pub const BOUNDARY_MAPPING_NOTICE: &str = "Only declared references are seen; credentials injected at run time look absent. Nothing named in the pipeline was contacted.";

// Define the structure called HopReport - Purpose: The whole result
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct HopReport {
    // Field holding the report name - Purpose: The cost command checks it
    pub report_format: String,
    // Field holding the version - Purpose: Version one
    pub schema_version: u64,
    // Field holding the pipeline format - Purpose: Which reader was used
    pub pipeline_format: String,
    // Field holding the steps - Purpose: Name and zone
    pub steps: Vec<ReportStep>,
    // Field holding the hops - Purpose: All of them, crossing or not
    pub hops: Vec<ReportHop>,
    // Field holding the flags - Purpose: Findings
    pub flags: Vec<Flag>,
    // Field holding waived flags - Purpose: Nothing disappears silently
    pub waived: Vec<Flag>,
    // Field holding warnings - Purpose: Stale entries
    pub warnings: Vec<String>,
    // Field holding the notice - Purpose: The limit of the evidence
    pub notice: String,
}

// Define the structure called ReportStep - Purpose: One step in the report
#[derive(Debug, Serialize, Deserialize)]
pub struct ReportStep {
    // Field holding the name - Purpose: Identity
    pub name: String,
    // Field holding the zone - Purpose: None when unmapped
    pub zone: Option<String>,
    // Field holding credential references - Purpose: Names only
    pub credential_references: Vec<String>,
}

// Define the structure called ReportHop - Purpose: One hop in the report
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReportHop {
    // Field holding the source - Purpose: A step
    pub from: String,
    // Field holding the destination - Purpose: A step, address or provider
    pub to: String,
    // Field holding the type - Purpose: step_to_step, step_to_location or credential_reach
    pub hop_type: String,
    // Field holding the scheme - Purpose: None when nothing declares it
    pub scheme: Option<String>,
    // Field holding the source zone - Purpose: None when unmapped
    pub from_zone: Option<String>,
    // Field holding the destination zone - Purpose: None when unmapped
    pub to_zone: Option<String>,
    // Field holding whether it crosses - Purpose: Different zones
    pub crossing: bool,
    // Field holding credential references - Purpose: Keys that serve the hop
    pub credential_references: Vec<String>,
    // Field holding the volume - Purpose: Cost
    pub gigabytes_per_run: Option<f64>,
}

// Define the structure called Flag - Purpose: One finding
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Flag {
    // Field holding the code - Purpose: Stable identifier
    pub code: String,
    // Field holding the source - Purpose: A step
    pub source: String,
    // Field holding the destination - Purpose: Empty for step findings
    pub destination: String,
    // Field holding the message - Purpose: Plain words
    pub message: String,
}

// Define boundary_mapping_scheme_is_encrypted with a scheme - Purpose: The built in list of encrypted schemes
fn boundary_mapping_scheme_is_encrypted(scheme: &str) -> bool {
    // Compare with the list - Purpose: Published in the Specification
    ["https", "tls", "wss", "grpcs", "ftps", "sftp", "amqps", "mqtts", "rediss", "abfss", "wasbs", "gs", "s3", "s3a"].contains(&scheme)
}

// Define boundary_mapping_scheme_is_plain with a scheme - Purpose: The built in list of plain schemes
fn boundary_mapping_scheme_is_plain(scheme: &str) -> bool {
    // Compare with the list - Purpose: Published in the Specification
    ["http", "ws", "ftp", "grpc", "amqp", "mqtt", "redis", "abfs", "wasb", "telnet"].contains(&scheme)
}

// Define boundary_mapping_place with an environment and an address - Purpose: The zone of the longest matching prefix
fn boundary_mapping_place(environment: &Environment, address: &str) -> Option<String> {
    // Keep prefixes that match on a name boundary - Purpose: A look alike name must not match
    let matching = environment.locations.iter().filter(|place| address.strip_prefix(place.prefix.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || rest.starts_with(':') || place.prefix.ends_with('/')) || place.prefix.strip_suffix('/') == Some(address));
    // Take the longest - Purpose: The most specific entry wins, and ties go to the smaller zone name
    matching.max_by(|left, right| (left.prefix.len(), &right.zone).cmp(&(right.prefix.len(), &left.zone))).map(|place| place.zone.clone())
}

// Define the structure called Mapper - Purpose: The state of one mapping
struct Mapper<'a> {
    // Field holding the environment - Purpose: Zones and facts
    environment: &'a Environment,
    // Field holding extra encrypted schemes - Purpose: From the policy
    extra: &'a [String],
    // Field holding providers by zone - Purpose: Fast lookup
    providers: BTreeMap<&'a str, &'a str>,
    // Field holding the hops - Purpose: Sorted and unique
    hops: BTreeSet<ReportHopKey>,
    // Field holding the flags - Purpose: Sorted and unique
    flags: BTreeSet<Flag>,
}

// Define the structure called ReportHopKey - Purpose: A hop before it has a float volume, so it can be ordered
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct ReportHopKey {
    // Field holding the source - Purpose: Sort first
    from: String,
    // Field holding the destination - Purpose: Sort second
    to: String,
    // Field holding the type - Purpose: Sort third
    hop_type: &'static str,
    // Field holding the scheme - Purpose: Distinct transports stay distinct
    scheme: Option<String>,
    // Field holding the source zone - Purpose: Report it
    from_zone: Option<String>,
    // Field holding the destination zone - Purpose: Report it
    to_zone: Option<String>,
    // Field holding references - Purpose: Report them
    credential_references: Vec<String>,
    // Field holding the volume in thousandths - Purpose: Whole number
    milli_gigabytes: Option<u64>,
}

// Define the implementation of the mapper - Purpose: Group the mapping steps
impl Mapper<'_> {
    // Define boundary_mapping_flag - Purpose: Add one finding
    fn boundary_mapping_flag(&mut self, code: &str, source: &str, destination: &str, message: String) {
        // Insert it - Purpose: Repeats collapse
        self.flags.insert(Flag { code: code.to_string(), source: source.to_string(), destination: destination.to_string(), message });
    }

    // Define boundary_mapping_kind with a use - Purpose: The environment wins over the pipeline
    fn boundary_mapping_kind(&self, credential: &CredentialUse) -> String {
        // Find the user's fact - Purpose: Match by reference
        let fact = self.environment.credentials.iter().find(|fact| fact.reference == credential.reference);
        // Return the stated kind or the declared one - Purpose: Unknown is presumed long lived later
        fact.and_then(|fact| fact.kind.clone()).unwrap_or_else(|| credential.kind.clone())
    }

    // Define boundary_mapping_add with a hop and the keys that serve it - Purpose: Record the hop and check it
    fn boundary_mapping_add(&mut self, hop: ReportHopKey, keys: &[CredentialUse]) {
        // Decide the crossing - Purpose: Both ends known and different
        let crossing = matches!((&hop.from_zone, &hop.to_zone), (Some(from), Some(to)) if from != to);
        // Note an external hop with an unplaced end - Purpose: Plain transport matters even before mapping
        let unplaced = hop.hop_type == "step_to_location" && hop.to_zone.is_none();
        // Read the scheme - Purpose: Transport check
        let scheme = hop.scheme.as_deref();
        // Conditional block: a data crossing or an unplaced address - Purpose: Check the transport
        if (crossing || unplaced) && hop.hop_type != "credential_reach" {
            // Choose by scheme - Purpose: Encrypted, plain or unknown
            match scheme {
                // Encrypted or allowed by policy - Purpose: No finding
                Some(name) if boundary_mapping_scheme_is_encrypted(name) || self.extra.iter().any(|allowed| allowed == name) => {}
                // Plain - Purpose: The headline finding
                Some(name) if boundary_mapping_scheme_is_plain(name) => self.boundary_mapping_flag("plain_transport", &hop.from, &hop.to, format!("the data crosses a boundary with {name}, which is not encrypted")),
                // A scheme the tool does not know - Purpose: Fail closed
                Some(name) => self.boundary_mapping_flag("undeclared_transport", &hop.from, &hop.to, format!("the scheme {name} is not known to be encrypted")),
                // Nothing declared - Purpose: Fail closed
                None => self.boundary_mapping_flag("undeclared_transport", &hop.from, &hop.to, "no file declares how the data crosses this boundary".to_string()),
            }
        }
        // Conditional block: a crossing - Purpose: Check the keys that serve it
        if crossing {
            // Loop block: each key - Purpose: One finding per key
            for key in keys {
                // Conditional block: not proven short lived - Purpose: Unknown is presumed long lived
                if self.boundary_mapping_kind(key) != "short_lived" {
                    // Flag it - Purpose: The headline finding
                    self.boundary_mapping_flag("long_lived_credential", &hop.from, &hop.to, format!("the crossing is served by the long-lived or unproven credential {}", key.reference));
                }
            }
        }
        // Keep the hop - Purpose: Report it
        self.hops.insert(hop);
    }
}

// Define boundary_mapping_map with a graph, an environment and extra schemes - Purpose: Produce the report
pub fn boundary_mapping_map(graph: &PipelineGraph, environment: &Environment, extra: &[String]) -> HopReport {
    // Index the providers - Purpose: Zone to provider
    let providers = environment.zones.iter().map(|zone| (zone.name.as_str(), zone.provider.as_str())).collect();
    // Create the mapper - Purpose: Holds the state
    let mut mapper = Mapper { environment, extra, providers, hops: BTreeSet::new(), flags: BTreeSet::new() };
    // Index the steps by name - Purpose: Hops refer to names
    let steps: BTreeMap<&str, &Step> = graph.steps.iter().map(|step| (step.name.as_str(), step)).collect();
    // Define the zone of a step - Purpose: Used many times
    let zone_of = |name: &str| environment.steps.get(name).cloned();
    // Choose the artifact store - Purpose: The environment wins
    let store = environment.artifact_store.as_deref().map(|text| address_scanning_redact(text).address).or_else(|| graph.artifact_store.clone());
    // Define a step to address hop - Purpose: Endpoints, stores and imports share it
    let location_hop = |from: &str, address: &str, milli_gigabytes: Option<u64>, keys: &[CredentialUse]| ReportHopKey { from: from.to_string(), to: address.to_string(), hop_type: "step_to_location", scheme: address_scanning_scheme(address), from_zone: zone_of(from), to_zone: boundary_mapping_place(environment, address), credential_references: keys.iter().map(|key| key.reference.clone()).collect(), milli_gigabytes };
    // Loop block: each step - Purpose: Step findings and endpoint hops
    for step in steps.values() {
        // Conditional block: the step has no zone - Purpose: Fail closed
        if zone_of(&step.name).is_none() {
            // Flag it - Purpose: An out of date environment must not pass
            mapper.boundary_mapping_flag("unmapped_step", &step.name, "", "the environment file gives this step no zone".to_string());
        }
        // Conditional block: a secret is written into the step - Purpose: Flag it wherever the step lives
        if step.has_literal_secret {
            // Flag it - Purpose: The value is never printed
            mapper.boundary_mapping_flag("literal_secret", &step.name, "", "a secret value is written into this step; it is not shown here".to_string());
        }
        // Collect the step keys - Purpose: They serve its endpoint hops
        let keys: Vec<CredentialUse> = step.credentials.iter().cloned().collect();
        // Loop block: each endpoint - Purpose: One hop per address
        for endpoint in &step.endpoints {
            // Build the hop - Purpose: From the step to the address
            let hop = location_hop(&step.name, &endpoint.address, None, &keys);
            // Conditional block: no prefix places the address - Purpose: Fail closed
            if hop.to_zone.is_none() {
                // Flag it - Purpose: The user must place it
                mapper.boundary_mapping_flag("unmapped_location", &step.name, &endpoint.address, "no location prefix of the environment file places this address".to_string());
            }
            // Record the hop - Purpose: Check transport and keys
            mapper.boundary_mapping_add(hop, &keys);
        }
        // Loop block: each key - Purpose: Find keys held far from their provider
        for key in &keys {
            // Find the provider of the key - Purpose: The environment wins
            let provider = environment.credentials.iter().find(|fact| fact.reference == key.reference).and_then(|fact| fact.provider.clone()).or_else(|| key.provider.clone());
            // Conditional block: the step zone and the key provider are both known and differ - Purpose: The key itself crosses
            if let (Some(provider), Some(zone)) = (provider, zone_of(&step.name)) && mapper.providers.get(zone.as_str()).is_some_and(|own| *own != provider) {
                // Build the hop - Purpose: From the step to the other provider
                let hop = ReportHopKey { from: step.name.clone(), to: format!("provider:{provider}"), hop_type: "credential_reach", scheme: None, from_zone: Some(zone), to_zone: Some(format!("provider:{provider}")), credential_references: vec![key.reference.clone()], milli_gigabytes: None };
                // Record the hop - Purpose: Check the key
                mapper.boundary_mapping_add(hop, std::slice::from_ref(key));
            }
        }
    }
    // Loop block: each data hop - Purpose: Step to step and through stores
    for data in &graph.hops {
        // Find the two steps - Purpose: A sub-pipeline value may have no step
        let ends: Vec<&Step> = [&data.from, &data.to].iter().filter_map(|name| steps.get(name.as_str()).copied()).collect();
        // Collect keys of both ends and of the hop - Purpose: Any of them may serve it
        let mut keys: BTreeSet<CredentialUse> = ends.iter().flat_map(|step| step.credentials.iter().cloned()).collect();
        // Add keys named on the hop only - Purpose: They may not be declared on a step
        keys.extend(data.credential_references.iter().filter(|name| !ends.iter().any(|step| step.credentials.iter().any(|key| &key.reference == *name))).map(|name| CredentialUse { reference: name.clone(), kind: "unknown".to_string(), provider: None }));
        // Turn the set into a list - Purpose: The helper takes a slice
        let keys: Vec<CredentialUse> = keys.into_iter().collect();
        // Choose the address the data passes through - Purpose: An import address or the artifact store
        let through = data.through.clone().or_else(|| if data.is_artifact { store.clone() } else { None });
        // Choose the scheme - Purpose: Declared, then passed through, then transport table
        let scheme = data.scheme.clone().or_else(|| through.as_deref().and_then(address_scanning_scheme)).or_else(|| mapper.environment.transports.iter().find(|transport| Some(&transport.from_zone) == zone_of(&data.from).as_ref() && Some(&transport.to_zone) == zone_of(&data.to).as_ref()).map(|transport| transport.scheme.to_ascii_lowercase()));
        // Record the step to step hop - Purpose: The heart of the map
        mapper.boundary_mapping_add(ReportHopKey { from: data.from.clone(), to: data.to.clone(), hop_type: "step_to_step", scheme, from_zone: zone_of(&data.from), to_zone: zone_of(&data.to), credential_references: keys.iter().map(|key| key.reference.clone()).collect(), milli_gigabytes: data.milli_gigabytes }, &keys);
        // Conditional block: the data passes through an address - Purpose: The store may be a third place
        if let Some(address) = through {
            // Loop block: each end - Purpose: The producer writes and the consumer reads
            for step in ends {
                // Collect this end's keys - Purpose: They serve its access
                let own: Vec<CredentialUse> = step.credentials.iter().cloned().collect();
                // Build the hop - Purpose: Step to store
                let hop = location_hop(&step.name, &address, None, &own);
                // Conditional block: the store is not placed - Purpose: Fail closed
                if hop.to_zone.is_none() {
                    // Flag it - Purpose: The user must place it
                    mapper.boundary_mapping_flag("unmapped_location", &step.name, &address, "no location prefix of the environment file places this artifact store".to_string());
                }
                // Record the hop - Purpose: Check transport and keys
                mapper.boundary_mapping_add(hop, &own);
            }
        }
    }
    // Warn about names the pipeline lacks - Purpose: The environment may be out of date
    let warnings = environment.steps.keys().filter(|name| !steps.contains_key(name.as_str())).map(|name| format!("the environment file maps the step {name}, which the pipeline does not have")).collect();
    // Turn steps into report rows - Purpose: Name, zone and key names
    let rows = steps.values().map(|step| ReportStep { name: step.name.clone(), zone: zone_of(&step.name), credential_references: step.credentials.iter().map(|key| key.reference.clone()).collect() }).collect();
    // Turn hop keys into report hops - Purpose: Add the crossing mark and the volume
    let hops = mapper.hops.into_iter().map(|hop| ReportHop { crossing: matches!((&hop.from_zone, &hop.to_zone), (Some(from), Some(to)) if from != to), from: hop.from, to: hop.to, hop_type: hop.hop_type.to_string(), scheme: hop.scheme, from_zone: hop.from_zone, to_zone: hop.to_zone, credential_references: hop.credential_references, gigabytes_per_run: hop.milli_gigabytes.map(|value| value as f64 / 1000.0) }).collect();
    // Assemble the report - Purpose: Done
    HopReport { report_format: "pipeline_trust_boundary_map_hop_report".to_string(), schema_version: 1, pipeline_format: graph.format.clone(), steps: rows, hops, flags: mapper.flags.into_iter().collect(), waived: Vec::new(), warnings, notice: BOUNDARY_MAPPING_NOTICE.to_string() }
}
