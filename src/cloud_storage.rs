// Import the error type - Purpose: Report unreadable locations
use crate::error_model::ToolError;
// Import the storage pieces - Purpose: Local paths reuse the local code
use crate::storage::{storage_is_cloud_address, LocalStorage, Storage, STORAGE_MAXIMUM_BYTES};
// Import the store trait - Purpose: One type for three platforms
use object_store::{path::Path as ObjectPath, ObjectStore, ObjectStoreExt};
// Import Arc - Purpose: Share the store
use std::sync::Arc;

// Define the structure called CloudStorage - Purpose: Local files and the three object stores
pub struct CloudStorage;

// Define the structure called CloudAddress - Purpose: The parts of one address
#[derive(Debug, PartialEq)]
pub struct CloudAddress {
    // Field holding the platform word - Purpose: gs, s3 or abfss
    pub platform: &'static str,
    // Field holding the bucket or container - Purpose: Which store
    pub container: String,
    // Field holding the Azure account - Purpose: Empty when not named
    pub account: String,
    // Field holding the object path - Purpose: Which object
    pub path: String,
}

// Define cloud_storage_parse with a location - Purpose: Split one cloud address
pub fn cloud_storage_parse(location: &str) -> Result<CloudAddress, ToolError> {
    // Build the failure - Purpose: One message
    let failure = || ToolError::error_model_location(format!("the location {location} is not a usable cloud address"));
    // Split the scheme - Purpose: Choose the platform
    let (scheme, rest) = location.split_once("://").ok_or_else(failure)?;
    // Choose the platform word - Purpose: Only three
    let platform = match scheme { "gs" => "gs", "s3" => "s3", "abfss" => "abfss", _ => return Err(failure()) };
    // Split the container from the path - Purpose: The first slash
    let (authority, path) = rest.split_once('/').ok_or_else(failure)?;
    // Split an Azure authority - Purpose: container at account.domain
    let (container, account) = match authority.split_once('@') { Some((container, host)) if platform == "abfss" => (container, host.split('.').next().unwrap_or("")), Some(_) => return Err(failure()), None => (authority, "") };
    // Conditional block: missing parts or dotted segments - Purpose: Refuse odd paths
    if container.is_empty() || path.is_empty() || path.split('/').any(|piece| piece.is_empty() || piece == "." || piece == "..") {
        // Return the failure - Purpose: Not usable
        return Err(failure());
    }
    // Return the parts - Purpose: Done
    Ok(CloudAddress { platform, container: container.to_string(), account: account.to_string(), path: path.to_string() })
}

// Define cloud_storage_open with an address - Purpose: Build the store with the platform's own credential search
fn cloud_storage_open(address: &CloudAddress) -> Result<Arc<dyn ObjectStore>, ToolError> {
    // Build the failure - Purpose: Never copy the library text, which could name a credential file
    let failure = |_| ToolError::error_model_location(format!("the {} store for {} could not be set up; check the standard credentials and settings", address.platform, address.container));
    // Choose by platform - Purpose: One builder each
    let store: Arc<dyn ObjectStore> = match address.platform {
        // Google Cloud Storage - Purpose: With the standard local emulator variable
        "gs" => {
            // Start from the environment - Purpose: Standard credential search
            let mut builder = object_store::gcp::GoogleCloudStorageBuilder::from_env().with_bucket_name(&address.container);
            // Read the emulator variable - Purpose: The same one other Google libraries honor
            let emulator = std::env::var("STORAGE_EMULATOR_HOST").unwrap_or_default();
            // Conditional block: an emulator is named - Purpose: Never search for or send a real credential
            if !emulator.trim().is_empty() {
                // Add the plain scheme when absent - Purpose: A bare host and port is allowed
                let base = if emulator.contains("://") { emulator.trim().to_string() } else { format!("http://{}", emulator.trim()) };
                // Build a placeholder credential - Purpose: It names no account
                let placeholder = Arc::new(object_store::StaticCredentialProvider::new(object_store::gcp::GcpCredential { bearer: "local-emulator-placeholder".to_string() }));
                // Point at the emulator - Purpose: Local only
                builder = builder.with_base_url(&base).with_skip_signature(true).with_credentials(placeholder);
            }
            // Finish it - Purpose: Same error handling
            Arc::new(builder.build().map_err(failure)?)
        }
        // Amazon Simple Storage Service - Purpose: Standard variables and roles
        "s3" => Arc::new(object_store::aws::AmazonS3Builder::from_env().with_bucket_name(&address.container).build().map_err(failure)?),
        // Azure Blob Storage - Purpose: Standard variables and identities
        _ => {
            // Start from the environment - Purpose: Standard credential search
            let mut builder = object_store::azure::MicrosoftAzureBuilder::from_env().with_container_name(&address.container);
            // Conditional block: the address names the account - Purpose: It wins over the variable
            if !address.account.is_empty() {
                // Set it - Purpose: Use the named account
                builder = builder.with_account(&address.account);
            }
            // Finish it - Purpose: Same error handling
            Arc::new(builder.build().map_err(failure)?)
        }
    };
    // Return the store - Purpose: Done
    Ok(store)
}

// Define cloud_storage_runtime - Purpose: A small runtime to wait for one request
fn cloud_storage_runtime() -> Result<tokio::runtime::Runtime, ToolError> {
    // Build it - Purpose: One thread is enough
    tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_| ToolError::error_model_location("the runtime for cloud storage could not be started"))
}

// Implement storage - Purpose: Route by address form
impl Storage for CloudStorage {
    // Define reading - Purpose: Bounded, like local files
    fn storage_read(&self, location: &str) -> Result<Vec<u8>, ToolError> {
        // Conditional block: a local path - Purpose: Same code as the default build
        if !storage_is_cloud_address(location) {
            // Read locally - Purpose: Done
            return LocalStorage.storage_read(location);
        }
        // Split the address - Purpose: Find the store
        let address = cloud_storage_parse(location)?;
        // Open the store - Purpose: Standard credentials
        let store = cloud_storage_open(&address)?;
        // Check the path - Purpose: The library rules
        let path = ObjectPath::parse(&address.path).map_err(|_| ToolError::error_model_location(format!("cannot read {location}")))?;
        // Fetch with the size checked before the body is taken - Purpose: Bounded memory
        let bytes = cloud_storage_runtime()?.block_on(async {
            // Ask for the object - Purpose: The answer carries the size
            let found = store.get(&path).await.map_err(|_| "not found or not readable")?;
            // Conditional block: too large - Purpose: Do not download it
            if found.meta.size > STORAGE_MAXIMUM_BYTES {
                // Refuse - Purpose: Name the limit
                return Err("larger than the limit of eight mebibytes");
            }
            // Take the body - Purpose: Done
            found.bytes().await.map_err(|_| "not found or not readable")
        });
        // Turn the reason into the error - Purpose: No library text is copied
        bytes.map(|bytes| bytes.to_vec()).map_err(|reason| ToolError::error_model_location(format!("cannot read {location}: {reason}")))
    }

    // Define writing - Purpose: Store a report
    fn storage_write(&self, location: &str, bytes: &[u8]) -> Result<(), ToolError> {
        // Conditional block: a local path - Purpose: Same code as the default build
        if !storage_is_cloud_address(location) {
            // Write locally - Purpose: Done
            return LocalStorage.storage_write(location, bytes);
        }
        // Split the address - Purpose: Find the store
        let address = cloud_storage_parse(location)?;
        // Open the store - Purpose: Standard credentials
        let store = cloud_storage_open(&address)?;
        // Build the failure - Purpose: One message
        let failure = || ToolError::error_model_location(format!("cannot write {location}"));
        // Check the path - Purpose: The library rules
        let path = ObjectPath::parse(&address.path).map_err(|_| failure())?;
        // Store it - Purpose: One request
        cloud_storage_runtime()?.block_on(store.put(&path, bytes.to_vec().into())).map(|_| ()).map_err(|_| failure())
    }
}
