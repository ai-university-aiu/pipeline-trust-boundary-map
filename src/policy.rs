// Import the report types - Purpose: Filter flags
use crate::boundary_mapping::{Flag, HopReport};
// Import the parsing helper - Purpose: Strict reading
use crate::document_parsing::document_parsing_typed;
// Import the error type - Purpose: Refuse bad policies
use crate::error_model::ToolError;
// Import the derive - Purpose: Strict reading
use serde::Deserialize;

// Define the structure called Policy - Purpose: The user's choices
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    // Field holding the version - Purpose: Only version one exists
    pub schema_version: u64,
    // Field holding ignored codes - Purpose: Turn a check off
    #[serde(default)]
    pub ignored_flag_codes: Vec<String>,
    // Field holding extra encrypted schemes - Purpose: Teach the tool a private scheme
    #[serde(default)]
    pub additional_encrypted_schemes: Vec<String>,
    // Field holding forbidden pairs - Purpose: Some crossings are never allowed
    #[serde(default)]
    pub forbidden_crossings: Vec<ForbiddenCrossing>,
    // Field holding waivers - Purpose: Temporary permissions
    #[serde(default)]
    pub waivers: Vec<Waiver>,
}

// Define the structure called ForbiddenCrossing - Purpose: One forbidden pair
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForbiddenCrossing {
    // Field holding the source zone - Purpose: Direction matters
    pub from_zone: String,
    // Field holding the destination zone - Purpose: Direction matters
    pub to_zone: String,
}

// Define the structure called Waiver - Purpose: One written permission
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Waiver {
    // Field holding the code - Purpose: Which finding
    pub code: String,
    // Field holding the source - Purpose: Which step
    pub source: String,
    // Field holding the destination - Purpose: Which end
    pub destination: String,
    // Field holding the reason - Purpose: Why it is allowed
    pub reason: String,
    // Field holding the owner - Purpose: Who answers for it
    pub owner: String,
    // Field holding the last valid day - Purpose: Waivers must end
    pub expires: String,
}

// Define policy_date_is_valid with text - Purpose: Accept only real dates in year, month, day form
pub fn policy_date_is_valid(text: &str) -> bool {
    // Split into three parts - Purpose: Fixed widths
    let parts: Vec<&str> = text.split('-').collect();
    // Conditional block: wrong shape - Purpose: Refuse early
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 || !parts.iter().all(|part| part.bytes().all(|byte| byte.is_ascii_digit())) {
        // Refuse - Purpose: Not a date
        return false;
    }
    // Read the three numbers - Purpose: Digits were checked
    let [year, month, day] = [0, 1, 2].map(|index| parts[index].parse::<u32>().unwrap_or(0));
    // Decide the leap year - Purpose: February differs
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    // Choose the month length - Purpose: Impossible days are refused
    let length = match month { 4 | 6 | 9 | 11 => 30, 2 => if leap { 29 } else { 28 }, 1..=12 => 31, _ => 0 };
    // Check the day - Purpose: Done
    day >= 1 && day <= length
}

// Define policy_parse with bytes - Purpose: Read and check the policy
pub fn policy_parse(bytes: &[u8]) -> Result<Policy, ToolError> {
    // Read strictly - Purpose: Unknown fields are refused
    let policy: Policy = document_parsing_typed(bytes, "policy file")?;
    // Define the codes that may be turned off - Purpose: Unmapped steps and written secrets may not
    let optional = ["unmapped_location", "plain_transport", "undeclared_transport", "long_lived_credential", "forbidden_crossing"];
    // Check every named code - Purpose: A typo or a protected code is refused
    let codes = policy.ignored_flag_codes.iter().map(String::as_str).chain(policy.waivers.iter().map(|waiver| waiver.code.as_str())).all(|code| optional.contains(&code));
    // Check every waiver is complete - Purpose: An owner, a reason and a real date
    let complete = policy.waivers.iter().all(|waiver| !waiver.owner.is_empty() && !waiver.reason.is_empty() && policy_date_is_valid(&waiver.expires));
    // Conditional block: any check failed - Purpose: Refuse the file
    if policy.schema_version != 1 || !codes || !complete {
        // Return the refusal - Purpose: Name what is checked
        return Err(ToolError::error_model_schema("policy file: schema_version must be 1, codes must be known and may not be unmapped_step or literal_secret, and each waiver needs a reason, an owner, and a real expiry date"));
    }
    // Return it - Purpose: Done
    Ok(policy)
}

// Define policy_apply with a report, a policy and a date - Purpose: Add forbidden pairs, then remove what is permitted
pub fn policy_apply(report: &mut HopReport, policy: &Policy, date: &str) {
    // Loop block: each crossing hop - Purpose: Find forbidden pairs
    for hop in report.hops.iter().filter(|hop| hop.crossing) {
        // Conditional block: the pair is forbidden - Purpose: Add a finding
        if policy.forbidden_crossings.iter().any(|pair| Some(&pair.from_zone) == hop.from_zone.as_ref() && Some(&pair.to_zone) == hop.to_zone.as_ref()) {
            // Add the finding - Purpose: Sorted below
            report.flags.push(Flag { code: "forbidden_crossing".to_string(), source: hop.from.clone(), destination: hop.to.clone(), message: "the policy forbids this pair of zones".to_string() });
        }
    }
    // Sort and merge - Purpose: Deterministic order
    report.flags.sort();
    // Drop repeats - Purpose: One finding once
    report.flags.dedup();
    // Remove ignored codes - Purpose: The user turned them off
    report.flags.retain(|flag| !policy.ignored_flag_codes.contains(&flag.code));
    // Split waived from remaining - Purpose: Expired waivers are void
    let (waived, remaining): (Vec<Flag>, Vec<Flag>) = std::mem::take(&mut report.flags).into_iter().partition(|flag| policy.waivers.iter().any(|waiver| waiver.code == flag.code && waiver.source == flag.source && waiver.destination == flag.destination && waiver.expires.as_str() >= date));
    // Keep the waived list - Purpose: Nothing disappears silently
    report.waived = waived;
    // Keep the remaining findings - Purpose: These decide the exit code
    report.flags = remaining;
}
