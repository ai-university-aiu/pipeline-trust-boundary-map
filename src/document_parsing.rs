// Import the error type - Purpose: Every refusal is a schema error
use crate::error_model::ToolError;
// Import the visitor traits - Purpose: See every JSON key so repeats can be refused
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
// Import the value types - Purpose: One tree for both formats
use serde_json::{Map, Number, Value};
// Import the YAML event parser - Purpose: See every YAML key so repeats can be refused
use yaml_rust2::parser::{Event, Parser};
// Import the scalar style - Purpose: Quoted scalars stay text
use yaml_rust2::scanner::TScalarStyle;

// Define the constant called DOCUMENT_MAXIMUM_DEPTH - Purpose: Bound recursion
const DOCUMENT_MAXIMUM_DEPTH: usize = 64;
// Define the constant called DOCUMENT_MAXIMUM_NODES - Purpose: Bound memory
const DOCUMENT_MAXIMUM_NODES: usize = 500_000;

// Define the structure called JsonNode - Purpose: A seed that builds a value while checking limits
struct JsonNode<'a> {
    // Field holding the depth - Purpose: Stop deep nesting
    depth: usize,
    // Field holding the node count - Purpose: Stop huge documents
    nodes: &'a mut usize,
}

// Implement the seed - Purpose: Let serde start the visitor
impl<'de> DeserializeSeed<'de> for JsonNode<'_> {
    // Name the result - Purpose: A plain JSON value
    type Value = Value;
    // Define deserialize - Purpose: Check the limits then visit
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        // Count this node - Purpose: Enforce the node limit
        *self.nodes += 1;
        // Conditional block: too deep or too large - Purpose: Refuse before recursing further
        if self.depth > DOCUMENT_MAXIMUM_DEPTH || *self.nodes > DOCUMENT_MAXIMUM_NODES {
            // Return the refusal - Purpose: Name the limit
            return Err(serde::de::Error::custom("the document is nested too deeply or is too large"));
        }
        // Visit the value - Purpose: Build it
        deserializer.deserialize_any(self)
    }
}

// Implement the visitor - Purpose: Build each JSON shape
impl<'de> Visitor<'de> for JsonNode<'_> {
    // Name the result - Purpose: A plain JSON value
    type Value = Value;
    // Define expecting - Purpose: Required by the trait
    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        // Write the words - Purpose: Used in error text
        formatter.write_str("a JSON value")
    }
    // Accept true or false - Purpose: Booleans
    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        // Return it - Purpose: Unchanged
        Ok(Value::Bool(value))
    }
    // Accept a signed number - Purpose: Negative integers
    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        // Return it - Purpose: Unchanged
        Ok(Value::from(value))
    }
    // Accept an unsigned number - Purpose: Positive integers
    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        // Return it - Purpose: Unchanged
        Ok(Value::from(value))
    }
    // Accept a fraction - Purpose: Prices and volumes
    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        // Return it, or nothing for an impossible number - Purpose: JSON has no infinity
        Ok(Number::from_f64(value).map_or(Value::Null, Value::Number))
    }
    // Accept text - Purpose: Strings
    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        // Return it - Purpose: Owned copy
        Ok(Value::String(value.to_string()))
    }
    // Accept null - Purpose: Absent values
    fn visit_unit<E>(self) -> Result<Value, E> {
        // Return null - Purpose: Unchanged
        Ok(Value::Null)
    }
    // Accept a list - Purpose: Arrays
    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        // Create the list - Purpose: Collect items
        let mut items = Vec::new();
        // Loop block: take each item - Purpose: Each is checked one level deeper
        while let Some(item) = access.next_element_seed(JsonNode { depth: self.depth + 1, nodes: &mut *self.nodes })? {
            // Keep the item - Purpose: Preserve order
            items.push(item);
        }
        // Return the list - Purpose: Done
        Ok(Value::Array(items))
    }
    // Accept an object - Purpose: Refuse a repeated key
    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        // Create the object - Purpose: Collect entries
        let mut entries = Map::new();
        // Loop block: take each key - Purpose: Check it before storing
        while let Some(key) = access.next_key::<String>()? {
            // Read the value - Purpose: One level deeper
            let value = access.next_value_seed(JsonNode { depth: self.depth + 1, nodes: &mut *self.nodes })?;
            // Conditional block: the key repeats - Purpose: A repeat could hide a setting
            if entries.insert(key, value).is_some() {
                // Return the refusal - Purpose: The key text is not echoed because it could be a secret
                return Err(serde::de::Error::custom("a key is repeated inside one object"));
            }
        }
        // Return the object - Purpose: Done
        Ok(Value::Object(entries))
    }
}

// Define document_parsing_json with text - Purpose: Strict JSON
fn document_parsing_json(text: &str) -> Result<Value, ToolError> {
    // Create the reader - Purpose: Stream over the text
    let mut reader = serde_json::Deserializer::from_str(text);
    // Create the counter - Purpose: Shared by all nodes
    let mut nodes = 0;
    // Read the tree and require the end - Purpose: Trailing text is an error
    let result = JsonNode { depth: 0, nodes: &mut nodes }.deserialize(&mut reader).and_then(|value| reader.end().map(|()| value));
    // Turn a failure into a schema error - Purpose: Only the position is reported, never the content
    result.map_err(|error| ToolError::error_model_schema(format!("the JSON is not acceptable at line {} column {}: it is malformed, repeats a key, or exceeds a size limit", error.line(), error.column())))
}

// Define document_parsing_scalar with text and style - Purpose: Type a YAML scalar the usual way
fn document_parsing_scalar(text: String, style: TScalarStyle) -> Value {
    // Conditional block: quoted or block text - Purpose: It is always text
    if style != TScalarStyle::Plain {
        // Return the text - Purpose: Unchanged
        return Value::String(text);
    }
    // Choose by spelling - Purpose: The core YAML words and numbers
    match text.as_str() {
        // Empty and null words - Purpose: Absent value
        "" | "~" | "null" | "Null" | "NULL" => Value::Null,
        // True words - Purpose: Boolean
        "true" | "True" | "TRUE" => Value::Bool(true),
        // False words - Purpose: Boolean
        "false" | "False" | "FALSE" => Value::Bool(false),
        // Anything else - Purpose: A number when it parses, otherwise text
        _ => text.parse::<i64>().map(Value::from).ok().or_else(|| text.parse::<f64>().ok().and_then(Number::from_f64).map(Value::Number)).unwrap_or(Value::String(text)),
    }
}

// Define document_parsing_next with the parser - Purpose: Fetch one YAML event
fn document_parsing_next<T: Iterator<Item = char>>(parser: &mut Parser<T>) -> Result<Event, ToolError> {
    // Read the event - Purpose: Report only the position on failure
    parser.next_token().map(|(event, _)| event).map_err(|error| ToolError::error_model_schema(format!("the YAML is malformed at line {}", error.marker().line())))
}

// Define document_parsing_yaml_node with parser, first event, depth and counter - Purpose: Build one value
fn document_parsing_yaml_node<T: Iterator<Item = char>>(parser: &mut Parser<T>, event: Event, depth: usize, nodes: &mut usize) -> Result<Value, ToolError> {
    // Count this node - Purpose: Enforce the node limit
    *nodes += 1;
    // Conditional block: too deep or too large - Purpose: Bounded recursion
    if depth > DOCUMENT_MAXIMUM_DEPTH || *nodes > DOCUMENT_MAXIMUM_NODES {
        // Return the refusal - Purpose: Name the limit
        return Err(ToolError::error_model_schema("the document is nested too deeply or is too large"));
    }
    // Choose by event - Purpose: Scalar, list, map or refusal
    match event {
        // A scalar - Purpose: Type it
        Event::Scalar(text, style, _, _) => Ok(document_parsing_scalar(text, style)),
        // A list - Purpose: Collect until its end
        Event::SequenceStart(_, _) => {
            // Create the list - Purpose: Collect items
            let mut items = Vec::new();
            // Loop block: read items - Purpose: Stop at the end event
            loop {
                // Read the next event - Purpose: Item or end
                let next = document_parsing_next(parser)?;
                // Conditional block: the end - Purpose: Leave the loop
                if next == Event::SequenceEnd {
                    // Return the list - Purpose: Done
                    return Ok(Value::Array(items));
                }
                // Keep the item - Purpose: One level deeper
                items.push(document_parsing_yaml_node(parser, next, depth + 1, nodes)?);
            }
        }
        // A map - Purpose: Collect pairs until its end
        Event::MappingStart(_, _) => {
            // Create the object - Purpose: Collect entries
            let mut entries = Map::new();
            // Loop block: read pairs - Purpose: Stop at the end event
            loop {
                // Read the next event - Purpose: Key or end
                let next = document_parsing_next(parser)?;
                // Conditional block: the end - Purpose: Leave the loop
                if next == Event::MappingEnd {
                    // Return the object - Purpose: Done
                    return Ok(Value::Object(entries));
                }
                // Conditional block: the key is not a scalar - Purpose: Only text keys are meaningful here
                let Event::Scalar(key, _, _, _) = next else {
                    // Return the refusal - Purpose: Complex keys are not accepted
                    return Err(ToolError::error_model_schema("a YAML key must be plain text"));
                };
                // Read the value event - Purpose: Follows the key
                let first = document_parsing_next(parser)?;
                // Build the value - Purpose: One level deeper
                let value = document_parsing_yaml_node(parser, first, depth + 1, nodes)?;
                // Conditional block: the key repeats - Purpose: A repeat could hide a setting
                if entries.insert(key, value).is_some() {
                    // Return the refusal - Purpose: The key text is not echoed
                    return Err(ToolError::error_model_schema("a key is repeated inside one YAML mapping"));
                }
            }
        }
        // An alias - Purpose: Aliases allow a small file to grow without bound
        Event::Alias(_) => Err(ToolError::error_model_schema("YAML aliases are not accepted")),
        // Anything else - Purpose: Not a value
        _ => Err(ToolError::error_model_schema("the YAML has an unexpected shape")),
    }
}

// Define document_parsing_parse with bytes - Purpose: Return every document in the file
pub fn document_parsing_parse(bytes: &[u8]) -> Result<Vec<Value>, ToolError> {
    // Decode the bytes - Purpose: Only UTF-8 text is accepted
    let text = std::str::from_utf8(bytes).map_err(|_| ToolError::error_model_schema("the input is not UTF-8 text"))?;
    // Remove a leading mark - Purpose: Some editors add one
    let text = text.trim_start_matches('\u{feff}');
    // Conditional block: it looks like JSON - Purpose: Use the strict JSON reader
    if matches!(text.trim_start().chars().next(), Some('{') | Some('[')) {
        // Return the single document - Purpose: JSON holds one
        return Ok(vec![document_parsing_json(text)?]);
    }
    // Create the YAML parser - Purpose: Read events one by one
    let mut parser = Parser::new_from_str(text);
    // Create the results - Purpose: One per document
    let mut documents = Vec::new();
    // Create the counter - Purpose: Shared by all documents
    let mut nodes = 0;
    // Loop block: read the stream - Purpose: Stop at its end
    loop {
        // Choose by event - Purpose: Document boundaries
        match document_parsing_next(&mut parser)? {
            // The stream ends - Purpose: Leave the loop
            Event::StreamEnd => break,
            // Boundaries - Purpose: Nothing to keep
            Event::StreamStart | Event::DocumentStart | Event::DocumentEnd | Event::Nothing => {}
            // The first node of a document - Purpose: Build it
            first => documents.push(document_parsing_yaml_node(&mut parser, first, 0, &mut nodes)?),
        }
    }
    // Conditional block: nothing found - Purpose: An empty file is not a document
    if documents.is_empty() {
        // Return the refusal - Purpose: Name the fault
        return Err(ToolError::error_model_schema("the input holds no document"));
    }
    // Return the documents - Purpose: Done
    Ok(documents)
}

// Define document_parsing_typed with bytes and a name - Purpose: Read one strict configuration document
pub fn document_parsing_typed<T: serde::de::DeserializeOwned>(bytes: &[u8], name: &str) -> Result<T, ToolError> {
    // Parse the documents - Purpose: Shared strict parsing
    let mut documents = document_parsing_parse(bytes).map_err(|error| ToolError::error_model_schema(format!("{name}: {}", error.message)))?;
    // Conditional block: more than one document - Purpose: Extra documents would be silently ignored
    if documents.len() != 1 {
        // Return the refusal - Purpose: Name the fault
        return Err(ToolError::error_model_schema(format!("{name}: exactly one document is expected")));
    }
    // Convert to the type - Purpose: Unknown fields and wrong types are refused
    serde_json::from_value(documents.remove(0)).map_err(|error| ToolError::error_model_schema(format!("{name}: {}", document_parsing_safe_reason(&error.to_string()))))
}

// Define document_parsing_safe_reason with a message - Purpose: Never echo a value that could be a secret
pub fn document_parsing_safe_reason(message: &str) -> String {
    // Conditional block: a missing field names only our own field - Purpose: It is safe and helpful
    if message.starts_with("missing field") {
        // Return it - Purpose: Unchanged
        return message.to_string();
    }
    // Return a general reason - Purpose: Other messages can quote the input
    "a field is unknown or has a wrong type or value".to_string()
}
