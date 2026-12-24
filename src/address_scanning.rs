// Import ordered sets - Purpose: Each address once
use std::collections::BTreeSet;

// Define the constant called ADDRESS_SCANNING_MAXIMUM_LENGTH - Purpose: Bound the look ahead so scanning stays linear
const ADDRESS_SCANNING_MAXIMUM_LENGTH: usize = 2_048;
// Define the constant called ADDRESS_SCANNING_MAXIMUM_ENDPOINTS - Purpose: Bound the addresses of one step
pub const ADDRESS_SCANNING_MAXIMUM_ENDPOINTS: usize = 200;

// Define the structure called ScannedAddress - Purpose: A redacted address and what was wrong with it
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScannedAddress {
    // Field holding the address without user, password, query or fragment - Purpose: Safe to print
    pub address: String,
    // Field holding whether it carried a secret - Purpose: Raise a literal secret flag
    pub carries_secret: bool,
}

// Define address_scanning_scheme with an address - Purpose: The part before the colon and slashes
pub fn address_scanning_scheme(address: &str) -> Option<String> {
    // Split at the marker - Purpose: Text without it has no scheme
    address.split_once("://").map(|(scheme, _)| scheme.to_ascii_lowercase())
}

// Define address_scanning_has_key_shape with text - Purpose: Recognize unmistakable secret shapes
pub fn address_scanning_has_key_shape(text: &str) -> bool {
    // Look for an Amazon long lived key identifier - Purpose: Four letters then sixteen capitals or digits
    let amazon = text.match_indices("AKIA").any(|(start, _)| text.as_bytes().get(start + 4..start + 20).is_some_and(|tail| tail.iter().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())));
    // Combine with the private key and account key markers - Purpose: These never belong in a pipeline
    amazon || (text.contains("-----BEGIN") && text.contains("PRIVATE KEY")) || text.contains("AccountKey=") || text.contains("SharedAccessSignature=")
}

// Define address_scanning_redact with an address - Purpose: Remove every place a secret usually sits
pub fn address_scanning_redact(raw: &str) -> ScannedAddress {
    // Split the scheme - Purpose: Keep it as written in lower case
    let (scheme, rest) = raw.split_once("://").unwrap_or(("", raw));
    // Cut the query and fragment - Purpose: Tokens often travel there
    let (body, tail) = rest.split_at(rest.find(['?', '#']).unwrap_or(rest.len()));
    // Split the host from the path - Purpose: User information sits before the host
    let (host, path) = body.split_at(body.find('/').unwrap_or(body.len()));
    // Separate any user information - Purpose: The last at sign ends it
    let (user, plain_host) = host.rsplit_once('@').map_or(("", host), |(user, after)| (user, after));
    // Lower the scheme - Purpose: Compare without case
    let scheme = scheme.to_ascii_lowercase();
    // Note whether a container name is in the user place - Purpose: Azure addresses write container before the at sign
    let container_form = matches!(scheme.as_str(), "abfss" | "abfs" | "wasbs" | "wasb") && !user.contains(':');
    // Note a host whose port is not a number - Purpose: That is a password cut short by a separator it contains
    let broken_port = !plain_host.starts_with('[') && plain_host.split_once(':').is_some_and(|(_, port)| !port.bytes().all(|byte| byte.is_ascii_digit()));
    // Note an at sign after the host - Purpose: With a colon in the host it means the at sign belongs to a password
    let stray_at = plain_host.contains(':') && !plain_host.starts_with('[') && (path.contains('@') || tail.contains('@'));
    // Hide a host that may hold part of a password - Purpose: Never print it
    let hidden = broken_port || stray_at;
    // Keep the container for Azure forms only - Purpose: It is part of the location, not a secret
    let shown_host = if hidden { "REDACTED".to_string() } else if container_form && !user.is_empty() { format!("{user}@{plain_host}") } else { plain_host.to_string() };
    // Detect a secret - Purpose: A password, a signed query or a key shape
    let carries_secret = user.contains(':') || (hidden && raw.contains('@')) || (path.contains("://") && path.contains('@')) || tail.contains("sig=") || tail.contains("token=") || tail.contains("X-Amz-Signature") || address_scanning_has_key_shape(raw);
    // Hide any path piece that looks like a key or holds user information - Purpose: A nested address can carry a password
    let shown_path: Vec<&str> = if hidden { Vec::new() } else { path.split('/').map(|piece| if address_scanning_has_key_shape(piece) || piece.contains('@') { "REDACTED" } else { piece }).collect() };
    // Return the safe address - Purpose: Done
    ScannedAddress { address: format!("{scheme}://{shown_host}{}", shown_path.join("/")), carries_secret }
}

// Define address_scanning_is_local with a redacted address - Purpose: Files and loopback never leave the step
fn address_scanning_is_local(address: &str) -> bool {
    // Take the text after the marker - Purpose: It starts with the host
    let rest = address.split_once("://").map_or("", |(_, rest)| rest);
    // Take the host alone - Purpose: Drop the path
    let host = rest.split('/').next().unwrap_or("");
    // Drop the port - Purpose: Compare names only
    let name = if host.starts_with('[') { host.split(']').next().unwrap_or("").trim_start_matches('[') } else { host.split(':').next().unwrap_or("") };
    // Compare with the local forms - Purpose: These are not crossings
    address.starts_with("file://") || name == "localhost" || name == "::1" || name.starts_with("127.")
}

// Define address_scanning_find with text - Purpose: Every address written anywhere inside the text
pub fn address_scanning_find(text: &str) -> BTreeSet<ScannedAddress> {
    // Create the set - Purpose: Collect addresses once each
    let mut found = BTreeSet::new();
    // Remember where the last address ended - Purpose: A marker inside an address is part of it, which keeps the scan linear
    let mut covered = 0;
    // Loop block: visit each marker - Purpose: A long script may hold several
    for (position, _) in text.match_indices("://") {
        // Conditional block: inside the last address - Purpose: Already taken
        if position < covered {
            // Skip it - Purpose: No rereading
            continue;
        }
        // Walk back over the scheme letters - Purpose: Find where the address starts
        let start = text[..position].rfind(|character: char| !(character.is_ascii_alphanumeric() || "+.-".contains(character))).map_or(0, |index| index + text[index..].chars().next().map_or(1, char::len_utf8));
        // Walk forward to a separator or the length limit - Purpose: Find where it ends without rereading the whole text
        let end = text[position + 3..].char_indices().find(|(index, character)| *index >= ADDRESS_SCANNING_MAXIMUM_LENGTH || character.is_whitespace() || "\"'<>()[]{},;|`\\".contains(*character)).map_or(text.len(), |(index, _)| position + 3 + index);
        // Note the covered text - Purpose: Later markers inside it are skipped
        covered = end;
        // Conditional block: there is no scheme - Purpose: A bare marker is not an address
        if start >= position {
            // Skip it - Purpose: Nothing names a transport
            continue;
        }
        // Note a host built at run time - Purpose: A template must not hide an address
        let unresolved = end == position + 3 && text[end..].starts_with('{');
        // Conditional block: nothing follows the marker - Purpose: A bare scheme word is not an address
        if end <= position + 3 && !unresolved {
            // Skip it - Purpose: No host at all
            continue;
        }
        // Choose the text to redact - Purpose: An unknown host is named as unresolved
        let raw = if unresolved { format!("{}unresolved", &text[start..end]) } else { text[start..end].trim_end_matches(['.', ':']).to_string() };
        // Redact it - Purpose: The raw form is never kept
        let scanned = address_scanning_redact(&raw);
        // Conditional block: it leaves the machine - Purpose: Local addresses are ignored
        if !address_scanning_is_local(&scanned.address) {
            // Keep it - Purpose: An endpoint of the step
            found.insert(scanned);
        }
        // Conditional block: past the limit - Purpose: The caller refuses the step, so stop collecting
        if found.len() > ADDRESS_SCANNING_MAXIMUM_ENDPOINTS {
            // Stop - Purpose: Bounded memory
            break;
        }
    }
    // Return the set - Purpose: Done
    found
}

// Define address_scanning_variable_provider with a name - Purpose: Recognize variables that carry static cloud keys
pub fn address_scanning_variable_provider(name: &str) -> Option<&'static str> {
    // Choose by name - Purpose: Only well known names, never guesses
    match name {
        // Amazon key variables - Purpose: Static key pair
        "AWS_ACCESS_KEY_ID" | "AWS_SECRET_ACCESS_KEY" => Some("amazon_web_services"),
        // Azure key variables - Purpose: Account keys and client secrets
        "AZURE_STORAGE_KEY" | "AZURE_STORAGE_ACCOUNT_KEY" | "AZURE_STORAGE_CONNECTION_STRING" | "AZURE_CLIENT_SECRET" => Some("microsoft_azure"),
        // Google key variables - Purpose: Key file and interface key
        "GOOGLE_APPLICATION_CREDENTIALS" | "GOOGLE_API_KEY" => Some("google_cloud"),
        // Anything else - Purpose: Not a known key
        _ => None,
    }
}

// Define address_scanning_value_is_secret with a name and value - Purpose: Detect a key written into the definition
pub fn address_scanning_value_is_secret(name: &str, value: &str) -> bool {
    // Note whether the variable holds the secret itself - Purpose: A file path or an identifier is not the secret
    let holds_secret = matches!(name, "AWS_SECRET_ACCESS_KEY" | "AZURE_STORAGE_KEY" | "AZURE_STORAGE_ACCOUNT_KEY" | "AZURE_CLIENT_SECRET" | "GOOGLE_API_KEY");
    // Combine with key shapes - Purpose: A reference starting with a dollar sign is not a literal
    address_scanning_has_key_shape(value) || (holds_secret && !value.is_empty() && !value.starts_with('$'))
}
