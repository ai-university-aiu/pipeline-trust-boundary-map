// Import the report types - Purpose: Render them
use crate::boundary_mapping::HopReport;
// Import the cost report - Purpose: Render it
use crate::cost_estimate::CostReport;
// Import the writing trait - Purpose: Build text
use std::fmt::Write;

// Define report_writer_line with text - Purpose: Control characters from names must not forge lines
fn report_writer_line(text: &str) -> String {
    // Replace control characters - Purpose: Keep one finding on one line
    text.chars().map(|character| if character.is_control() { '?' } else { character }).collect()
}

// Define report_writer_json with a value - Purpose: Stable pretty JSON with a final newline
pub fn report_writer_json<T: serde::Serialize>(value: &T) -> Result<String, crate::error_model::ToolError> {
    // Serialize - Purpose: A failure here is a program fault
    serde_json::to_string_pretty(value).map(|text| text + "\n").map_err(|_| crate::error_model::ToolError { kind: crate::error_model::ErrorKind::Internal, message: "the report could not be written".to_string() })
}

// Define report_writer_text with a hop report - Purpose: A short plain form for people
pub fn report_writer_text(report: &HopReport) -> String {
    // Count the crossings - Purpose: Summary line
    let crossings = report.hops.iter().filter(|hop| hop.crossing).count();
    // Start with the summary - Purpose: The answer first
    let mut text = format!("steps {} hops {} crossings {crossings} flags {} waived {}\n", report.steps.len(), report.hops.len(), report.flags.len(), report.waived.len());
    // Loop block: each crossing - Purpose: The map
    for hop in report.hops.iter().filter(|hop| hop.crossing) {
        // Write the line - Purpose: Ends, zones, type and scheme
        let _ = writeln!(text, "{}", report_writer_line(&format!("crossing {} to {} zones {} to {} type {} scheme {}", hop.from, hop.to, hop.from_zone.as_deref().unwrap_or("unknown"), hop.to_zone.as_deref().unwrap_or("unknown"), hop.hop_type, hop.scheme.as_deref().unwrap_or("not declared"))));
    }
    // Loop block: each flag - Purpose: The findings
    for flag in &report.flags {
        // Write the line - Purpose: Code, place and reason
        let _ = writeln!(text, "{}", report_writer_line(&format!("flag {} at {} {}: {}", flag.code, flag.source, flag.destination, flag.message)));
    }
    // Loop block: each warning - Purpose: Stale entries
    for warning in &report.warnings {
        // Write the line - Purpose: Visible
        let _ = writeln!(text, "warning {}", report_writer_line(warning));
    }
    // End with the notice - Purpose: The limit of the evidence
    text + &report.notice + "\n"
}

// Define report_writer_cost_text with a cost report - Purpose: A short plain form for people
pub fn report_writer_cost_text(report: &CostReport) -> String {
    // Create the text - Purpose: One line per crossing
    let mut text = String::new();
    // Loop block: each row - Purpose: Detail
    for row in &report.crossings {
        // Write the line - Purpose: Ends and cost
        let _ = writeln!(text, "{}", report_writer_line(&format!("cost {} to {}: {}", row.from, row.to, row.cost_per_run)));
    }
    // Write the total - Purpose: Say when it is partial
    let _ = writeln!(text, "{}", report_writer_line(&format!("known total per run {} {} ({})", report.known_total_per_run, report.currency, if report.total_is_complete { "complete" } else { "incomplete" })));
    // Return the text - Purpose: Done
    text
}
