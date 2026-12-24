// Import the report types - Purpose: Read saved reports
use crate::boundary_mapping::HopReport;
// Import the parsing helper - Purpose: Strict reading
use crate::document_parsing::document_parsing_typed;
// Import the error type - Purpose: Refuse bad files
use crate::error_model::ToolError;
// Import the volume helper - Purpose: Same rounding everywhere
use crate::neutral_graph::neutral_graph_thousandths;
// Import the derives - Purpose: Read prices and write costs
use serde::{Deserialize, Serialize};

// Define the structure called Prices - Purpose: The user's price table
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prices {
    // Field holding the version - Purpose: Only version one exists
    pub schema_version: u64,
    // Field holding the currency - Purpose: Reported as given
    pub currency: String,
    // Field holding the prices - Purpose: Per zone pair
    pub prices: Vec<Price>,
    // Field holding volumes - Purpose: When the report has none
    #[serde(default)]
    pub volumes: Vec<Volume>,
}

// Define the structure called Price - Purpose: One zone pair price
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Price {
    // Field holding the source zone - Purpose: Direction matters
    pub from_zone: String,
    // Field holding the destination zone - Purpose: Direction matters
    pub to_zone: String,
    // Field holding the price - Purpose: Money per gigabyte
    pub price_per_gigabyte: f64,
}

// Define the structure called Volume - Purpose: One hop volume
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    // Field holding the source - Purpose: Match the hop
    pub from: String,
    // Field holding the destination - Purpose: Match the hop
    pub to: String,
    // Field holding the volume - Purpose: Per run
    pub gigabytes_per_run: f64,
}

// Define the structure called CostReport - Purpose: The result of the cost command
#[derive(Serialize)]
pub struct CostReport {
    // Field holding the report name - Purpose: Identify the file
    pub report_format: String,
    // Field holding the version - Purpose: Version one
    pub schema_version: u64,
    // Field holding the currency - Purpose: As supplied
    pub currency: String,
    // Field holding one row per crossing - Purpose: Detail
    pub crossings: Vec<CostRow>,
    // Field holding the sum of known rows - Purpose: Six decimal places
    pub known_total_per_run: String,
    // Field holding whether nothing is unknown - Purpose: A partial total must say so
    pub total_is_complete: bool,
}

// Define the structure called CostRow - Purpose: One crossing
#[derive(Serialize)]
pub struct CostRow {
    // Field holding the source - Purpose: Identity
    pub from: String,
    // Field holding the destination - Purpose: Identity
    pub to: String,
    // Field holding the source zone - Purpose: Price key
    pub from_zone: String,
    // Field holding the destination zone - Purpose: Price key
    pub to_zone: String,
    // Field holding the volume - Purpose: None when unknown
    pub gigabytes_per_run: Option<f64>,
    // Field holding the cost text - Purpose: A number or the word unknown
    pub cost_per_run: String,
}

// Define cost_estimate_money with billionths - Purpose: Write six decimal places from whole numbers
fn cost_estimate_money(billionths: u128) -> String {
    // Round to millionths - Purpose: Half rounds up
    let millionths = (billionths + 500) / 1000;
    // Format the two parts - Purpose: Exact text
    format!("{}.{:06}", millionths / 1_000_000, millionths % 1_000_000)
}

// Define cost_estimate_run with report bytes and price bytes - Purpose: Multiply volumes by prices
pub fn cost_estimate_run(report_bytes: &[u8], price_bytes: &[u8]) -> Result<CostReport, ToolError> {
    // Read the report - Purpose: Strict parsing then typed
    let report: HopReport = document_parsing_typed(report_bytes, "hop report")?;
    // Read the prices - Purpose: Strict
    let prices: Prices = document_parsing_typed(price_bytes, "prices file")?;
    // Conditional block: wrong report or version or price - Purpose: Refuse nonsense
    if report.report_format != "pipeline_trust_boundary_map_hop_report" || prices.schema_version != 1 || prices.prices.iter().any(|price| !(0.0..=1.0e9).contains(&price.price_per_gigabyte)) {
        // Return the refusal - Purpose: Name what is checked
        return Err(ToolError::error_model_schema("cost: the report must be a hop report, the prices schema_version 1, and every price between zero and one thousand million"));
    }
    // Create the rows - Purpose: Fill below
    let mut rows = Vec::new();
    // Create the total - Purpose: Billionths of the currency
    let mut total: u128 = 0;
    // Create the completeness mark - Purpose: Turns false on any unknown
    let mut complete = true;
    // Loop block: each data crossing - Purpose: A key reaching a provider moves no data
    for hop in report.hops.iter().filter(|hop| hop.crossing && hop.hop_type != "credential_reach") {
        // Read the zones - Purpose: A crossing has both
        let (from_zone, to_zone) = (hop.from_zone.clone().unwrap_or_default(), hop.to_zone.clone().unwrap_or_default());
        // Find the volume - Purpose: The prices file wins over the report
        let volume = prices.volumes.iter().find(|volume| volume.from == hop.from && volume.to == hop.to).map(|volume| volume.gigabytes_per_run).or(hop.gigabytes_per_run);
        // Turn it into thousandths - Purpose: Whole numbers
        let thousandths = volume.map(neutral_graph_thousandths).transpose()?;
        // Find the price - Purpose: By zone pair
        let price = prices.prices.iter().find(|price| price.from_zone == from_zone && price.to_zone == to_zone).map(|price| (price.price_per_gigabyte * 1_000_000.0).round() as u128);
        // Multiply when both are known - Purpose: Unknown stays unknown
        let cost = price.zip(thousandths).map(|(price, amount)| price * u128::from(amount));
        // Add to the total or mark incomplete - Purpose: Honest totals
        match cost { Some(value) => total = total.saturating_add(value), None => complete = false }
        // Keep the row - Purpose: Detail
        rows.push(CostRow { from: hop.from.clone(), to: hop.to.clone(), from_zone, to_zone, gigabytes_per_run: volume, cost_per_run: cost.map_or_else(|| "unknown".to_string(), cost_estimate_money) });
    }
    // Return the cost report - Purpose: Done
    Ok(CostReport { report_format: "pipeline_trust_boundary_map_cost_report".to_string(), schema_version: 1, currency: prices.currency, crossings: rows, known_total_per_run: cost_estimate_money(total), total_is_complete: complete })
}
