// Import the address limit - Purpose: Bound one step
use crate::address_scanning::ADDRESS_SCANNING_MAXIMUM_ENDPOINTS;
// Import the mapping - Purpose: The core
use crate::boundary_mapping::{boundary_mapping_map, HopReport};
// Import the cost command - Purpose: Price crossings
use crate::cost_estimate::cost_estimate_run;
// Import the parser - Purpose: Read the pipeline
use crate::document_parsing::document_parsing_parse;
// Import the environment reader - Purpose: Zones
use crate::environment_file::environment_file_parse;
// Import the error type - Purpose: Exit codes
use crate::error_model::{ErrorKind, ToolError};
// Import the Kubeflow reader - Purpose: One of two formats
use crate::kubeflow_reader::kubeflow_reader_read;
// Import the neutral reader - Purpose: One of two formats
use crate::neutral_graph::neutral_graph_read;
// Import the graph - Purpose: Reader result
use crate::pipeline_graph::{PipelineGraph, PIPELINE_GRAPH_MAXIMUM_HOPS, PIPELINE_GRAPH_MAXIMUM_STEPS};
// Import the policy - Purpose: The check command
use crate::policy::{policy_apply, policy_date_is_valid, policy_parse};
// Import the writers - Purpose: Output
use crate::report_writer::{report_writer_cost_text, report_writer_json, report_writer_text};
// Import the storage trait - Purpose: All input and output passes through it
use crate::storage::Storage;
// Import the argument parser - Purpose: Standard help and errors
use clap::{Args, Parser, Subcommand, ValueEnum};

// Define the structure called CommandOutcome - Purpose: Return everything a run produced so tests can inspect it
pub struct CommandOutcome {
    // Field holding the exit code - Purpose: The published contract
    pub exit_code: i32,
    // Field holding standard output - Purpose: The report
    pub standard_output: String,
    // Field holding standard error - Purpose: The error message
    pub standard_error: String,
}

// Define the structure called CommandLine - Purpose: The program arguments
#[derive(Parser)]
#[command(name = "pipeline_trust_boundary_map", version, about = "Lists the hops of a machine learning pipeline that cross trust boundaries")]
struct CommandLine {
    // Field holding the command - Purpose: map, check or cost
    #[command(subcommand)]
    command: Command,
}

// Define the type called Command - Purpose: The three commands
#[derive(Subcommand)]
enum Command {
    // List hops and flags - Purpose: The map command
    #[command(name = "map")]
    Map(MapArguments),
    // Map and apply a policy - Purpose: The check command
    #[command(name = "check")]
    Check {
        // Field holding the shared arguments - Purpose: Same inputs as map
        #[command(flatten)]
        inputs: MapArguments,
        // Field holding the policy location - Purpose: Required
        #[arg(long)]
        policy: String,
        // Field holding the date for waivers - Purpose: Repeatable runs
        #[arg(long = "as_of_date")]
        as_of_date: Option<String>,
    },
    // Estimate transfer cost - Purpose: The cost command
    #[command(name = "cost")]
    Cost {
        // Field holding the report location - Purpose: A saved hop report
        #[arg(long)]
        report: String,
        // Field holding the prices location - Purpose: The user's table
        #[arg(long)]
        prices: String,
        // Field holding output choices - Purpose: Shared
        #[command(flatten)]
        output: OutputArguments,
    },
}

// Define the structure called MapArguments - Purpose: Inputs shared by map and check
#[derive(Args)]
struct MapArguments {
    // Field holding the pipeline location - Purpose: Required
    #[arg(long)]
    pipeline: String,
    // Field holding the environment location - Purpose: Required
    #[arg(long)]
    environment: String,
    // Field holding output choices - Purpose: Shared
    #[command(flatten)]
    output: OutputArguments,
}

// Define the structure called OutputArguments - Purpose: Where and how to write
#[derive(Args)]
struct OutputArguments {
    // Field holding the format - Purpose: json or text
    #[arg(long = "output_format", value_enum, default_value = "json")]
    output_format: OutputFormat,
    // Field holding an optional location - Purpose: Write instead of print
    #[arg(long)]
    output: Option<String>,
}

// Define the type called OutputFormat - Purpose: The two forms
#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    // Machine readable - Purpose: Default
    Json,
    // Plain lines - Purpose: For people
    Text,
}

// Define command_line_today - Purpose: Today in Coordinated Universal Time without a calendar library
fn command_line_today() -> String {
    // Count whole days since 1970 - Purpose: A clock before then counts as zero
    let days = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs() / 86_400) as i64;
    // Shift to an era that starts in March of year zero - Purpose: Leap days fall at the end of a year
    let shifted = days + 719_468;
    // Find the four hundred year era - Purpose: The calendar repeats
    let era = shifted / 146_097;
    // Find the day within the era - Purpose: Next step
    let day_of_era = shifted - era * 146_097;
    // Find the year within the era - Purpose: Remove leap days
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    // Find the day within the year - Purpose: Year starts in March
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // Find the month counted from March - Purpose: Standard formula
    let march_month = (5 * day_of_year + 2) / 153;
    // Find the day of the month - Purpose: Standard formula
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    // Turn into the usual month - Purpose: January is one
    let month = if march_month < 10 { march_month + 3 } else { march_month - 9 };
    // Correct the year for January and February - Purpose: They belong to the next year
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    // Format it - Purpose: Year, month, day
    format!("{year:04}-{month:02}-{day:02}")
}

// Define command_line_graph with bytes - Purpose: Pick the reader by the shape of the document
fn command_line_graph(bytes: &[u8]) -> Result<PipelineGraph, ToolError> {
    // Parse every document - Purpose: Strict and bounded
    let mut documents = document_parsing_parse(bytes).map_err(|error| ToolError::error_model_schema(format!("pipeline file: {}", error.message)))?;
    // Read the first document's marks - Purpose: Decide the format
    let first = &documents[0];
    // Conditional block: the neutral format - Purpose: It says so
    let graph = if first.get("format").and_then(serde_json::Value::as_str) == Some("neutral_step_graph") && documents.len() == 1 {
        // Read it - Purpose: Neutral reader
        neutral_graph_read(documents.remove(0))?
    // Alternative: compiled Kubeflow - Purpose: It has these two tables
    } else if first.get("root").is_some() && first.get("deploymentSpec").is_some() {
        // Read it - Purpose: Kubeflow reader
        kubeflow_reader_read(&documents)?
    // Alternative: anything else - Purpose: No partial pass
    } else {
        // Name the format when the document declares one - Purpose: Help the person, echoing only safe words
        let kind = ["apiVersion", "kind"].iter().filter_map(|key| first.get(*key).and_then(serde_json::Value::as_str)).filter(|text| text.len() < 60 && text.chars().all(|character| character.is_ascii_alphanumeric() || "./-".contains(character))).collect::<Vec<_>>().join(" ");
        // Return the refusal - Purpose: List what is read
        return Err(ToolError::error_model_schema(format!("unsupported pipeline format {}: only neutral_step_graph and compiled Kubeflow Pipelines version two are read", if kind.is_empty() { "(not named)" } else { &kind })));
    };
    // Conditional block: too large a graph - Purpose: Bounded running time
    if graph.steps.len() > PIPELINE_GRAPH_MAXIMUM_STEPS || graph.hops.len() > PIPELINE_GRAPH_MAXIMUM_HOPS {
        // Return the refusal - Purpose: Name the limit
        return Err(ToolError::error_model_schema("the pipeline has too many steps or hops"));
    }
    // Conditional block: one step or hop declares too much - Purpose: Bound the findings
    if graph.steps.iter().any(|step| step.endpoints.len() > ADDRESS_SCANNING_MAXIMUM_ENDPOINTS || step.credentials.len() > 50) || graph.hops.iter().any(|hop| hop.credential_references.len() > 50) {
        // Return the refusal - Purpose: Name the limit
        return Err(ToolError::error_model_schema("a step may name at most 200 addresses and 50 credentials, and a hop at most 50 credential references"));
    }
    // Return the graph - Purpose: Done
    Ok(graph)
}

// Define command_line_map with inputs and extra schemes - Purpose: Read both files and map them
fn command_line_map(inputs: &MapArguments, extra: &[String], storage: &dyn Storage) -> Result<HopReport, ToolError> {
    // Read the pipeline - Purpose: First input
    let graph = command_line_graph(&storage.storage_read(&inputs.pipeline)?)?;
    // Read the environment - Purpose: Second input
    let environment = environment_file_parse(&storage.storage_read(&inputs.environment)?)?;
    // Map them - Purpose: Pure core
    Ok(boundary_mapping_map(&graph, &environment, extra))
}

// Define command_line_deliver with text, output choices and code - Purpose: Print or write the report
fn command_line_deliver(text: String, output: &OutputArguments, code: i32, storage: &dyn Storage) -> Result<CommandOutcome, ToolError> {
    // Conditional block: a location was given - Purpose: Write there and print nothing
    if let Some(location) = &output.output {
        // Write it - Purpose: A failure is code three
        storage.storage_write(location, text.as_bytes())?;
        // Return without output - Purpose: Done
        return Ok(CommandOutcome { exit_code: code, standard_output: String::new(), standard_error: String::new() });
    }
    // Return the text - Purpose: Printed by the program
    Ok(CommandOutcome { exit_code: code, standard_output: text, standard_error: String::new() })
}

// Define command_line_dispatch with a command - Purpose: Run one command
fn command_line_dispatch(command: Command, storage: &dyn Storage) -> Result<CommandOutcome, ToolError> {
    // Choose by command - Purpose: map, check or cost
    let (report, output) = match command {
        // Map - Purpose: No policy
        Command::Map(inputs) => (command_line_map(&inputs, &[], storage)?, inputs.output),
        // Check - Purpose: Policy changes schemes, pairs and waivers
        Command::Check { inputs, policy, as_of_date } => {
            // Read the policy - Purpose: Before mapping because it adds schemes
            let policy = policy_parse(&storage.storage_read(&policy)?)?;
            // Choose the date - Purpose: Given or today
            let date = as_of_date.unwrap_or_else(command_line_today);
            // Conditional block: not a real date - Purpose: A typo must not extend a waiver
            if !policy_date_is_valid(&date) {
                // Return the refusal - Purpose: Name the form
                return Err(ToolError::error_model_schema("--as_of_date must be a real date written as year-month-day"));
            }
            // Lower the added schemes - Purpose: Compare without case
            let extra: Vec<String> = policy.additional_encrypted_schemes.iter().map(|scheme| scheme.to_ascii_lowercase()).collect();
            // Map with them - Purpose: Pure core
            let mut report = command_line_map(&inputs, &extra, storage)?;
            // Apply the rest - Purpose: Pairs, ignored codes and waivers
            policy_apply(&mut report, &policy, &date);
            // Return both - Purpose: Written below
            (report, inputs.output)
        }
        // Cost - Purpose: A different report, finished here
        Command::Cost { report, prices, output } => {
            // Compute the costs - Purpose: From the two files
            let costs = cost_estimate_run(&storage.storage_read(&report)?, &storage.storage_read(&prices)?)?;
            // Render them - Purpose: Chosen form
            let text = match output.output_format { OutputFormat::Json => report_writer_json(&costs)?, OutputFormat::Text => report_writer_cost_text(&costs) };
            // Deliver with success - Purpose: Cost is not a check
            return command_line_deliver(text, &output, 0, storage);
        }
    };
    // Render the hop report - Purpose: Chosen form
    let text = match output.output_format { OutputFormat::Json => report_writer_json(&report)?, OutputFormat::Text => report_writer_text(&report) };
    // Deliver with the finding code - Purpose: One when any flag remains
    command_line_deliver(text, &output, i32::from(!report.flags.is_empty()), storage)
}

// Define command_line_execute with arguments and storage - Purpose: The whole program without the process around it
pub fn command_line_execute(arguments: &[String], storage: &dyn Storage) -> CommandOutcome {
    // Parse the arguments after the program name - Purpose: Add the name the parser expects
    let parsed = CommandLine::try_parse_from(std::iter::once("pipeline_trust_boundary_map".to_string()).chain(arguments.iter().cloned()));
    // Conditional block: help, version or a usage error - Purpose: Help succeeds and errors are configuration errors
    let command = match parsed {
        // Parsed - Purpose: Continue
        Ok(line) => line.command,
        // Refused - Purpose: Route the text to the right stream
        Err(error) => {
            // Return the outcome - Purpose: Code zero for help, two for errors
            return if error.use_stderr() { CommandOutcome { exit_code: 2, standard_output: String::new(), standard_error: error.to_string() } } else { CommandOutcome { exit_code: 0, standard_output: error.to_string(), standard_error: String::new() } };
        }
    };
    // Run it, catching a fault - Purpose: A crash must become code four
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| command_line_dispatch(command, storage))).unwrap_or_else(|_| Err(ToolError { kind: ErrorKind::Internal, message: "internal error".to_string() }));
    // Turn an error into an outcome - Purpose: Message on standard error
    result.unwrap_or_else(|error| CommandOutcome { exit_code: error.error_model_exit_code(), standard_output: String::new(), standard_error: format!("error: {}\n", error.message) })
}
