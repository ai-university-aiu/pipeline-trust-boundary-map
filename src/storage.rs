// Import the error type - Purpose: Report unreadable locations
use crate::error_model::ToolError;
// Import the reading trait - Purpose: Bounded reads
use std::io::Read;

// Define the constant called STORAGE_MAXIMUM_BYTES - Purpose: Refuse inputs over eight mebibytes
pub const STORAGE_MAXIMUM_BYTES: u64 = 8 * 1024 * 1024;

// Define the trait called Storage - Purpose: Let tests replace the real files with a stand-in
pub trait Storage {
    // Declare reading - Purpose: Fetch a whole bounded document
    fn storage_read(&self, location: &str) -> Result<Vec<u8>, ToolError>;
    // Declare writing - Purpose: Save a report
    fn storage_write(&self, location: &str, bytes: &[u8]) -> Result<(), ToolError>;
}

// Define the structure called LocalStorage - Purpose: Files on this computer only
pub struct LocalStorage;

// Define storage_is_cloud_address with a location - Purpose: Recognize the three cloud address forms
pub fn storage_is_cloud_address(location: &str) -> bool {
    // Compare the start of the text - Purpose: These three prefixes name object stores
    ["gs://", "s3://", "abfss://"].iter().any(|prefix| location.starts_with(prefix))
}

// Implement storage for local files - Purpose: The default build reads and writes only the local disk
impl Storage for LocalStorage {
    // Define reading - Purpose: Read at most the size limit from a regular file
    fn storage_read(&self, location: &str) -> Result<Vec<u8>, ToolError> {
        // Conditional block: a cloud address - Purpose: This build cannot reach object stores
        if storage_is_cloud_address(location) {
            // Return the refusal - Purpose: Name the feature that is needed
            return Err(ToolError::error_model_location(format!("the location {location} needs a program built with the feature cloud_storage")));
        }
        // Build the failure text - Purpose: The same words serve every read failure
        let failure = || ToolError::error_model_location(format!("cannot read {location}"));
        // Look at the file - Purpose: Devices and pipes could block or never end
        let metadata = std::fs::metadata(location).map_err(|_| failure())?;
        // Conditional block: not a regular file - Purpose: Only ordinary files are inputs
        if !metadata.is_file() {
            // Return the failure - Purpose: A folder or device is unreadable input
            return Err(failure());
        }
        // Create the buffer - Purpose: Hold the bytes
        let mut bytes = Vec::new();
        // Open the file - Purpose: Read it with a limit
        let file = std::fs::File::open(location).map_err(|_| failure())?;
        // Read one byte past the limit at most - Purpose: Detect an oversized file without reading all of it
        file.take(STORAGE_MAXIMUM_BYTES + 1).read_to_end(&mut bytes).map_err(|_| failure())?;
        // Conditional block: too large - Purpose: Bound the memory used
        if bytes.len() as u64 > STORAGE_MAXIMUM_BYTES {
            // Return the refusal - Purpose: Name the limit
            return Err(ToolError::error_model_location(format!("{location} is larger than the limit of eight mebibytes")));
        }
        // Return the bytes - Purpose: Hand them to the parser
        Ok(bytes)
    }

    // Define writing - Purpose: Save a report to a local path
    fn storage_write(&self, location: &str, bytes: &[u8]) -> Result<(), ToolError> {
        // Conditional block: a cloud address - Purpose: This build cannot reach object stores
        if storage_is_cloud_address(location) {
            // Return the refusal - Purpose: Name the feature that is needed
            return Err(ToolError::error_model_location(format!("the location {location} needs a program built with the feature cloud_storage")));
        }
        // Write the file - Purpose: A failure is an unwritable location
        std::fs::write(location, bytes).map_err(|_| ToolError::error_model_location(format!("cannot write {location}")))
    }
}
