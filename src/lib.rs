// Declare the address scanning module - Purpose: Find, redact and classify addresses and key shapes
pub mod address_scanning;
// Declare the mapping module - Purpose: The pure core that produces hops and flags
pub mod boundary_mapping;
// Declare the cloud module only with the feature - Purpose: The default build has no cloud code
#[cfg(feature = "cloud_storage")]
pub mod cloud_storage;
// Declare the command line module - Purpose: Arguments, dispatch and exit codes
pub mod command_line;
// Declare the cost module - Purpose: Whole number cost arithmetic
pub mod cost_estimate;
// Declare the parsing module - Purpose: Strict bounded JSON and YAML
pub mod document_parsing;
// Declare the environment module - Purpose: Zones, locations, credentials and transports
pub mod environment_file;
// Declare the error module - Purpose: One error type with an exit code
pub mod error_model;
// Declare the Kubeflow reader - Purpose: Compiled Kubeflow Pipelines definitions
pub mod kubeflow_reader;
// Declare the neutral reader - Purpose: The hand written step graph
pub mod neutral_graph;
// Declare the graph module - Purpose: The shared model of steps and hops
pub mod pipeline_graph;
// Declare the policy module - Purpose: Ignored codes, forbidden pairs and waivers
pub mod policy;
// Declare the writer module - Purpose: JSON and plain text
pub mod report_writer;
// Declare the storage module - Purpose: The only door to files and object stores
pub mod storage;
