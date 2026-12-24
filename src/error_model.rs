// Define the type called ErrorKind - Purpose: Name the three ways a run can fail
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ErrorKind {
    // Variant for a bad configuration or schema - Purpose: Exit code two
    Schema,
    // Variant for an unreadable input or location - Purpose: Exit code three
    Location,
    // Variant for a fault inside the program - Purpose: Exit code four
    Internal,
}

// Define the structure called ToolError - Purpose: Carry the kind and a message that holds no secret
#[derive(Debug, Clone)]
pub struct ToolError {
    // Field holding the kind - Purpose: Choose the exit code
    pub kind: ErrorKind,
    // Field holding the message - Purpose: Tell the person what to fix
    pub message: String,
}

// Implement helpers on the error - Purpose: Short constructors keep call sites readable
impl ToolError {
    // Define error_model_schema with a message - Purpose: Build a schema error
    pub fn error_model_schema(message: impl Into<String>) -> ToolError {
        // Return the error - Purpose: Carry the schema kind
        ToolError { kind: ErrorKind::Schema, message: message.into() }
    }

    // Define error_model_location with a message - Purpose: Build a location error
    pub fn error_model_location(message: impl Into<String>) -> ToolError {
        // Return the error - Purpose: Carry the location kind
        ToolError { kind: ErrorKind::Location, message: message.into() }
    }

    // Define error_model_exit_code with the error itself - Purpose: Map the kind to the published exit code
    pub fn error_model_exit_code(&self) -> i32 {
        // Choose by kind - Purpose: The codes are part of the contract
        match self.kind {
            // Schema maps to two - Purpose: Published contract
            ErrorKind::Schema => 2,
            // Location maps to three - Purpose: Published contract
            ErrorKind::Location => 3,
            // Internal maps to four - Purpose: Published contract
            ErrorKind::Internal => 4,
        }
    }
}
