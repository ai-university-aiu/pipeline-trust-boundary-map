// Import the address helpers - Purpose: Find endpoints and keys
use crate::address_scanning::{address_scanning_find, address_scanning_has_key_shape, address_scanning_redact, address_scanning_value_is_secret, address_scanning_variable_provider};
// Import the error type - Purpose: Refuse what is not understood
use crate::error_model::ToolError;
// Import the graph model - Purpose: The result
use crate::pipeline_graph::{CredentialUse, DataHop, PipelineGraph, Step, PIPELINE_GRAPH_MAXIMUM_HOPS, PIPELINE_GRAPH_MAXIMUM_STEPS};
// Import the value type - Purpose: Walk the parsed tree
use serde_json::{Map, Value};
// Import ordered collections - Purpose: Deterministic results
use std::collections::{BTreeMap, BTreeSet};

// Define the constant called KUBEFLOW_MAXIMUM_NESTING - Purpose: Stop a component that contains itself
const KUBEFLOW_MAXIMUM_NESTING: usize = 16;

// Define the structure called Source - Purpose: Where a value really comes from
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Source {
    // Field holding the producing step - Purpose: The start of the hop
    step: String,
    // Field holding whether it is an artifact - Purpose: Artifacts are stored
    is_artifact: bool,
}

// Define the type called Bindings - Purpose: Map a name to every step that can supply it
type Bindings = BTreeMap<String, BTreeSet<Source>>;

// Define the structure called Walker - Purpose: The state of one reading
struct Walker<'a> {
    // Field holding the component table - Purpose: Tasks refer to components
    components: &'a Map<String, Value>,
    // Field holding the executor table - Purpose: Components refer to executors
    executors: &'a Map<String, Value>,
    // Field holding the platform table - Purpose: Secrets are declared there
    platform: Map<String, Value>,
    // Field holding the graph - Purpose: The result being built
    graph: PipelineGraph,
    // Field holding importer addresses by step - Purpose: Consumers read from them
    imports: BTreeMap<String, String>,
    // Field holding the amount of work done - Purpose: Stop a definition that expands without bound
    work: usize,
}

// Define kubeflow_fail with a reason - Purpose: One form for every refusal
fn kubeflow_fail(reason: &str) -> ToolError {
    // Return the schema error - Purpose: Name the format
    ToolError::error_model_schema(format!("compiled Kubeflow Pipelines definition: {reason}"))
}

// Define kubeflow_object with a value - Purpose: Treat an absent table as empty
fn kubeflow_object(value: Option<&Value>) -> Map<String, Value> {
    // Copy the object when there is one - Purpose: Simple access
    value.and_then(Value::as_object).cloned().unwrap_or_default()
}

// Define kubeflow_text with a value and key - Purpose: Read a required text field
fn kubeflow_text<'a>(value: &'a Value, key: &str) -> Result<&'a str, ToolError> {
    // Return the text or refuse - Purpose: No partial pass
    value.get(key).and_then(Value::as_str).ok_or_else(|| kubeflow_fail(&format!("a required text field {key} is missing")))
}

// Define kubeflow_strings with a value - Purpose: Every text anywhere inside a value
fn kubeflow_strings<'a>(value: &'a Value, found: &mut Vec<&'a str>) {
    // Choose by shape - Purpose: Recurse into lists and objects
    match value {
        // Text - Purpose: Keep it
        Value::String(text) => found.push(text),
        // List - Purpose: Each item
        Value::Array(items) => items.iter().for_each(|item| kubeflow_strings(item, found)),
        // Object - Purpose: Each value
        Value::Object(entries) => entries.values().for_each(|item| kubeflow_strings(item, found)),
        // Other - Purpose: No text
        _ => {}
    }
}

// Define kubeflow_scan with a step and a value - Purpose: Record addresses and written keys
fn kubeflow_scan(step: &mut Step, value: &Value) {
    // Collect the texts - Purpose: Arguments, constants and scripts
    let mut texts = Vec::new();
    // Walk the value - Purpose: Fill the list
    kubeflow_strings(value, &mut texts);
    // Loop block: each text - Purpose: Scan it
    for text in texts {
        // Remember a key shape - Purpose: Flag it
        step.has_literal_secret |= address_scanning_has_key_shape(text);
        // Loop block: each address - Purpose: An endpoint of the step
        for scanned in address_scanning_find(text) {
            // Remember a secret in the address - Purpose: Flag it
            step.has_literal_secret |= scanned.carries_secret;
            // Keep the address - Purpose: Already redacted
            step.endpoints.insert(scanned);
        }
    }
}

// Define the implementation of the walker - Purpose: Group the reading steps
impl Walker<'_> {
    // Define kubeflow_executor_step with a name and label - Purpose: Build a leaf step
    fn kubeflow_executor_step(&mut self, name: &str, label: &str) -> Result<Step, ToolError> {
        // Find the executor - Purpose: The label must exist
        let executor = self.executors.get(label).and_then(Value::as_object).ok_or_else(|| kubeflow_fail("a component names a missing executor"))?;
        // Start the step - Purpose: Name only
        let mut step = Step { name: name.to_string(), ..Step::default() };
        // Conditional block: a container - Purpose: Scan its command, arguments and environment
        if let Some(container) = executor.get("container") {
            // Loop block: command and arguments - Purpose: Addresses hide there
            for key in ["command", "args"] {
                // Scan the list - Purpose: Fill endpoints
                kubeflow_scan(&mut step, container.get(key).unwrap_or(&Value::Null));
            }
            // Loop block: environment entries - Purpose: Keys are often passed this way
            for entry in container.get("env").and_then(Value::as_array).into_iter().flatten() {
                // Read the name - Purpose: Required
                let variable = kubeflow_text(entry, "name")?;
                // Read the value - Purpose: May be absent
                let value = entry.get("value").and_then(Value::as_str).unwrap_or("");
                // Scan the value - Purpose: Addresses and key shapes
                kubeflow_scan(&mut step, &Value::String(value.to_string()));
                // Remember a written secret - Purpose: Flag it
                step.has_literal_secret |= address_scanning_value_is_secret(variable, value);
                // Conditional block: a known key variable - Purpose: A credential use
                if let Some(provider) = address_scanning_variable_provider(variable) {
                    // Keep the use - Purpose: Only the variable name is stored
                    step.credentials.insert(CredentialUse { reference: variable.to_string(), kind: "unknown".to_string(), provider: Some(provider.to_string()) });
                }
            }
        // Alternative: an importer - Purpose: It brings data from an address
        } else if let Some(importer) = executor.get("importer") {
            // Scan the address - Purpose: An endpoint of the importer
            kubeflow_scan(&mut step, importer.get("artifactUri").unwrap_or(&Value::Null));
            // Read a constant address - Purpose: Consumers read from the same place
            let constant = importer.pointer("/artifactUri/constant").or_else(|| importer.pointer("/artifactUri/constantValue/stringValue")).and_then(Value::as_str);
            // Conditional block: the address is fixed - Purpose: Remember it redacted
            if let Some(address) = constant.filter(|text| text.contains("://")) {
                // Keep it - Purpose: Used when hops are built
                self.imports.insert(name.to_string(), address_scanning_redact(address).address);
            // Alternative: the address is chosen at run time - Purpose: An unknown origin must not pass
            } else {
                // Name it as unresolved - Purpose: No location places it, so it is flagged
                let unresolved = address_scanning_redact("runtime://unresolved");
                // Keep it as an endpoint - Purpose: Flag the importer
                step.endpoints.insert(unresolved.clone());
                // Keep it for consumers - Purpose: Their data comes from there
                self.imports.insert(name.to_string(), unresolved.address);
            }
        // Alternative: another executor kind - Purpose: Refuse rather than half read
        } else {
            // Return the refusal - Purpose: No partial pass
            return Err(kubeflow_fail("an executor is neither a container nor an importer"));
        }
        // Conditional block: platform settings exist - Purpose: Secrets are declared there
        if let Some(settings) = self.platform.get(label) {
            // Loop block: both secret forms - Purpose: Variables and files
            for form in ["secretAsEnv", "secretAsVolume"] {
                // Loop block: each secret - Purpose: A credential use
                for secret in settings.get(form).and_then(Value::as_array).into_iter().flatten() {
                    // Read the secret name in any published spelling - Purpose: A runtime name stays unnamed
                    let reference = secret.get("secretName").or_else(|| secret.pointer("/secretNameParameter/runtimeValue/constant")).and_then(Value::as_str).unwrap_or("secret_named_at_run_time");
                    // Find a provider from the variables it fills - Purpose: Know where the key belongs
                    let provider = secret.get("keyToEnv").and_then(Value::as_array).into_iter().flatten().filter_map(|pair| pair.get("envVar").and_then(Value::as_str)).find_map(address_scanning_variable_provider);
                    // Keep the use - Purpose: Presumed long lived by the mapper
                    step.credentials.insert(CredentialUse { reference: crate::neutral_graph::neutral_graph_reference(reference).0, kind: "unknown".to_string(), provider: provider.map(str::to_string) });
                }
            }
        }
        // Return the step - Purpose: Done
        Ok(step)
    }

    // Define kubeflow_input with one input, the outputs of sibling tasks and the outer bindings - Purpose: Find the real producers
    fn kubeflow_input(&self, input: &Value, outputs: &BTreeMap<String, Bindings>, outer: &Bindings, is_artifact: bool, constants: &mut Vec<Value>) -> Result<BTreeSet<Source>, ToolError> {
        // Read the object - Purpose: Every input is one
        let entry = input.as_object().ok_or_else(|| kubeflow_fail("a task input has an unknown shape"))?;
        // Ignore the selector expression when picking the source kind - Purpose: It only narrows a value
        let mut kinds = entry.iter().filter(|(key, _)| key.as_str() != "parameterExpressionSelector");
        // Conditional block: not exactly one source - Purpose: Refuse rather than guess
        let (Some((kind, detail)), None) = (kinds.next(), kinds.next()) else {
            // Return the refusal - Purpose: No partial pass
            return Err(kubeflow_fail("a task input has an unknown shape"));
        };
        // Choose by source kind - Purpose: Each published form
        match kind.as_str() {
            // A sibling task output - Purpose: Follow it to the real producer
            "taskOutputArtifact" | "taskOutputParameter" => {
                // Read the producer - Purpose: Required
                let producer = kubeflow_text(detail, "producerTask")?;
                // Read the output name - Purpose: Required
                let key = kubeflow_text(detail, if is_artifact { "outputArtifactKey" } else { "outputParameterKey" })?;
                // Find the producer outputs - Purpose: The task must exist
                let found = outputs.get(producer).ok_or_else(|| kubeflow_fail("a task input names a missing task"))?;
                // Find its sources - Purpose: A leaf task answers for any output name
                let sources = found.get(key).or_else(|| found.get("")).ok_or_else(|| kubeflow_fail("a task input names a missing output"))?;
                // Mark the kind of data - Purpose: Artifacts travel through the artifact store, parameters do not
                Ok(sources.iter().map(|source| Source { step: source.step.clone(), is_artifact }).collect())
            }
            // An input of the enclosing component - Purpose: Use the outer binding
            "componentInputArtifact" | "componentInputParameter" => Ok(detail.as_str().and_then(|name| outer.get(name)).cloned().unwrap_or_default()),
            // A fixed or run time value - Purpose: No step produces it, but it may hold an address
            "runtimeValue" => {
                // Keep it for scanning - Purpose: Addresses in constants are endpoints
                constants.push(detail.clone());
                // Return no producer - Purpose: Not a hop
                Ok(BTreeSet::new())
            }
            // The status of a task - Purpose: It carries no pipeline data
            "taskFinalStatus" => Ok(BTreeSet::new()),
            // Anything else - Purpose: No partial pass
            _ => Err(kubeflow_fail("a task input has an unknown shape")),
        }
    }

    // Define kubeflow_walk with a graph component, a prefix, the bindings and the depth - Purpose: Visit tasks in dependency order
    fn kubeflow_walk(&mut self, dag: &Value, prefix: &str, outer: &Bindings, depth: usize) -> Result<Bindings, ToolError> {
        // Conditional block: nested too deeply - Purpose: A component cycle would never end
        if depth > KUBEFLOW_MAXIMUM_NESTING {
            // Return the refusal - Purpose: Name the limit
            return Err(kubeflow_fail("sub-pipelines are nested too deeply or contain themselves"));
        }
        // Read the tasks - Purpose: Required
        let tasks = dag.get("tasks").and_then(Value::as_object).ok_or_else(|| kubeflow_fail("a graph has no tasks"))?;
        // Create the produced outputs - Purpose: Filled as tasks are visited
        let mut outputs: BTreeMap<String, Bindings> = BTreeMap::new();
        // Create the waiting list - Purpose: Tasks not yet visited
        let mut waiting: Vec<(&String, &Value)> = tasks.iter().collect();
        // Loop block: until all tasks are visited - Purpose: Producers come before consumers
        while !waiting.is_empty() {
            // Remember the count - Purpose: Detect a cycle
            let before = waiting.len();
            // Create the next waiting list - Purpose: Tasks still blocked
            let mut blocked = Vec::new();
            // Loop block: each waiting task - Purpose: Visit the ready ones
            for (name, task) in waiting {
                // Collect the producers it names - Purpose: Both input tables
                let ready = ["/inputs/artifacts", "/inputs/parameters"].iter().flat_map(|path| task.pointer(path).and_then(Value::as_object).into_iter().flat_map(Map::values)).filter_map(|input| input.get("taskOutputArtifact").or_else(|| input.get("taskOutputParameter"))).filter_map(|detail| detail.get("producerTask").and_then(Value::as_str)).all(|producer| outputs.contains_key(producer) || !tasks.contains_key(producer));
                // Conditional block: ready or blocked - Purpose: Visit only when producers are known
                if ready {
                    // Visit the task - Purpose: Record what it produces
                    let produced = self.kubeflow_task(name, task, prefix, &outputs, outer, depth)?;
                    // Keep its outputs - Purpose: Later tasks read them
                    outputs.insert(name.clone(), produced);
                // Alternative: a producer is not visited yet - Purpose: The task stays in the list
                } else {
                    // Keep it waiting - Purpose: Try again
                    blocked.push((name, task));
                }
            }
            // Conditional block: no progress - Purpose: The tasks depend on each other
            if blocked.len() == before {
                // Return the refusal - Purpose: Name the fault
                return Err(kubeflow_fail("tasks depend on each other in a circle"));
            }
            // Continue with the blocked ones - Purpose: Next round
            waiting = blocked;
        }
        // Create the outputs of this graph - Purpose: The parent reads them
        let mut results = Bindings::new();
        // Loop block: artifact and parameter outputs - Purpose: Both tables
        for (name, output) in kubeflow_object(dag.pointer("/outputs/artifacts")).into_iter().chain(kubeflow_object(dag.pointer("/outputs/parameters"))) {
            // Collect the selectors in any published form - Purpose: One, many or a choice
            let selectors: Vec<Value> = output.get("artifactSelectors").or_else(|| output.pointer("/valueFromOneof/parameterSelectors")).and_then(Value::as_array).cloned().unwrap_or_else(|| output.get("valueFromParameter").cloned().into_iter().collect());
            // Conditional block: no selector - Purpose: Refuse an unknown form
            if selectors.is_empty() {
                // Return the refusal - Purpose: No partial pass
                return Err(kubeflow_fail("a graph output has an unknown shape"));
            }
            // Create the sources of this output - Purpose: Union of the selectors
            let mut sources = BTreeSet::new();
            // Loop block: each selector - Purpose: Follow it
            for selector in selectors {
                // Find the inner producer - Purpose: It must exist
                let inner = outputs.get(kubeflow_text(&selector, "producerSubtask")?).ok_or_else(|| kubeflow_fail("a graph output names a missing task"))?;
                // Read the key - Purpose: Either spelling
                let key = selector.get("outputArtifactKey").or_else(|| selector.get("outputParameterKey")).and_then(Value::as_str).unwrap_or("");
                // Add its sources - Purpose: A leaf answers for any key
                sources.extend(inner.get(key).or_else(|| inner.get("")).cloned().ok_or_else(|| kubeflow_fail("a graph output names a missing output"))?);
            }
            // Keep the output - Purpose: Done
            results.insert(name, sources);
        }
        // Return the outputs - Purpose: Done
        Ok(results)
    }

    // Define kubeflow_task with one task - Purpose: Build its step or walk its sub-pipeline, and add its hops
    fn kubeflow_task(&mut self, name: &str, task: &Value, prefix: &str, outputs: &BTreeMap<String, Bindings>, outer: &Bindings, depth: usize) -> Result<Bindings, ToolError> {
        // Count the work - Purpose: Repeated sub-pipelines could multiply without bound
        self.work += 1;
        // Conditional block: too much work - Purpose: Bounded running time
        if self.work > PIPELINE_GRAPH_MAXIMUM_STEPS {
            // Return the refusal - Purpose: Name the limit
            return Err(kubeflow_fail("there are too many tasks"));
        }
        // Build the full name - Purpose: Sub-pipeline tasks carry their parent name
        let full = format!("{prefix}{name}");
        // Conditional block: the name looks like a key - Purpose: It would be printed
        if address_scanning_has_key_shape(&full) {
            // Return the refusal - Purpose: The name is not echoed
            return Err(kubeflow_fail("a task name looks like a key"));
        }
        // Find the component - Purpose: Required
        let component = task.pointer("/componentRef/name").and_then(Value::as_str).and_then(|reference| self.components.get(reference)).ok_or_else(|| kubeflow_fail("a task names a missing component"))?;
        // Create the bindings of the task inputs - Purpose: Input name to producers
        let mut bindings = Bindings::new();
        // Create the constants - Purpose: Scanned for addresses
        let mut constants = Vec::new();
        // Loop block: both input tables - Purpose: Resolve every input
        for (table, is_artifact) in [("/inputs/artifacts", true), ("/inputs/parameters", false)] {
            // Loop block: each input - Purpose: Find its producers
            for (input_name, input) in kubeflow_object(task.pointer(table)) {
                // Resolve it - Purpose: Follow sub-pipelines
                let sources = self.kubeflow_input(&input, outputs, outer, is_artifact, &mut constants)?;
                // Keep the binding - Purpose: Sub-pipelines read it
                bindings.insert(input_name, sources);
            }
        }
        // Loop block: both loop forms - Purpose: A loop item comes from the listed input
        for (form, source_key) in [("parameterIterator", "inputParameter"), ("artifactIterator", "inputArtifact")] {
            // Conditional block: the task loops - Purpose: Bind the item name
            if let Some(iterator) = task.get(form) {
                // Read the item name - Purpose: Required
                let item = kubeflow_text(iterator, "itemInput")?;
                // Find the producers of the list - Purpose: A fixed list has none
                let sources = iterator.pointer(&format!("/items/{source_key}")).and_then(Value::as_str).and_then(|list| bindings.get(list)).cloned().unwrap_or_default();
                // Scan a fixed list - Purpose: It may hold addresses
                constants.extend(iterator.get("items").cloned());
                // Bind the item - Purpose: Inner tasks read it
                bindings.insert(item.to_string(), sources);
            }
        }
        // Conditional block: a sub-pipeline - Purpose: Walk it and pass its outputs up
        if let Some(dag) = component.get("dag") {
            // Conditional block: fixed values given to a sub-pipeline - Purpose: Attach their addresses to it
            let mut holder = Step { name: full.clone(), ..Step::default() };
            // Scan the fixed values - Purpose: Find addresses
            constants.iter().for_each(|value| kubeflow_scan(&mut holder, value));
            // Conditional block: something was found - Purpose: Keep a step so it is not lost
            if !holder.endpoints.is_empty() || holder.has_literal_secret {
                // Keep the holder - Purpose: It must be mapped like any step
                self.graph.steps.push(holder);
            }
            // Walk the inner graph - Purpose: Its outputs are this task's outputs
            return self.kubeflow_walk(dag, &format!("{full}/"), &bindings, depth + 1);
        }
        // Read the executor label - Purpose: A leaf component needs one
        let label = kubeflow_text(component, "executorLabel")?;
        // Build the step - Purpose: Container or importer
        let mut step = self.kubeflow_executor_step(&full, label)?;
        // Scan the fixed values - Purpose: Addresses given as parameters
        constants.iter().for_each(|value| kubeflow_scan(&mut step, value));
        // Keep the step - Purpose: Done
        self.graph.steps.push(step);
        // Loop block: each producer of each input - Purpose: One hop per source
        for source in bindings.values().flatten() {
            // Find an import address - Purpose: Imported artifacts are read from where they live
            let through = if source.is_artifact { self.imports.get(&source.step).cloned() } else { None };
            // Build the hop - Purpose: The scheme comes from the import address when there is one
            let hop = DataHop { from: source.step.clone(), to: full.clone(), scheme: through.as_deref().and_then(crate::address_scanning::address_scanning_scheme), credential_references: BTreeSet::new(), milli_gigabytes: None, is_artifact: source.is_artifact, through };
            // Conditional block: not yet listed - Purpose: One hop per pair and kind
            if !self.graph.hops.contains(&hop) {
                // Keep it - Purpose: Done
                self.graph.hops.push(hop);
            }
            // Conditional block: too many hops - Purpose: Bounded running time
            if self.graph.hops.len() > PIPELINE_GRAPH_MAXIMUM_HOPS {
                // Return the refusal - Purpose: Name the limit
                return Err(kubeflow_fail("there are too many hops"));
            }
        }
        // Answer for any output name with this step - Purpose: Leaf outputs are all produced here
        Ok(BTreeMap::from([(String::new(), BTreeSet::from([Source { step: full, is_artifact: false }]))]))
    }
}

// Define kubeflow_reader_read with the documents - Purpose: Build the graph from a compiled definition
pub fn kubeflow_reader_read(documents: &[Value]) -> Result<PipelineGraph, ToolError> {
    // Take the pipeline document - Purpose: It is the first
    let main = &documents[0];
    // Create the platform table - Purpose: Filled from the other documents
    let mut platform = Map::new();
    // Loop block: platform documents - Purpose: Only Kubernetes settings are known
    for extra in &documents[1..] {
        // Read the platforms table - Purpose: Required in an extra document
        let platforms = extra.get("platforms").and_then(Value::as_object).ok_or_else(|| kubeflow_fail("an extra document is not a platform document"))?;
        // Conditional block: another platform - Purpose: No partial pass
        if platforms.keys().any(|key| key != "kubernetes") {
            // Return the refusal - Purpose: Name the fault
            return Err(kubeflow_fail("only the kubernetes platform is understood"));
        }
        // Add the executor settings - Purpose: Secrets live there
        platform.extend(kubeflow_object(extra.pointer("/platforms/kubernetes/deploymentSpec/executors")));
    }
    // Read the tables - Purpose: Required by the format
    let components = kubeflow_object(main.get("components"));
    // Read the executors - Purpose: Containers and importers
    let executors = kubeflow_object(main.pointer("/deploymentSpec/executors"));
    // Create the walker - Purpose: Holds the state
    let mut walker = Walker { components: &components, executors: &executors, platform, graph: PipelineGraph { format: "kubeflow_pipelines".to_string(), ..PipelineGraph::default() }, imports: BTreeMap::new(), work: 0 };
    // Find the root graph - Purpose: Required
    let dag = main.pointer("/root/dag").ok_or_else(|| kubeflow_fail("there is no root graph"))?;
    // Walk it - Purpose: Build steps and hops
    walker.kubeflow_walk(dag, "", &Bindings::new(), 0)?;
    // Read the default artifact store - Purpose: Artifacts travel through it
    walker.graph.artifact_store = main.get("defaultPipelineRoot").and_then(Value::as_str).filter(|text| text.contains("://")).map(|text| address_scanning_redact(text).address);
    // Conditional block: no steps - Purpose: An empty pipeline would pass while checking nothing
    if walker.graph.steps.is_empty() {
        // Return the refusal - Purpose: Name the fault
        return Err(kubeflow_fail("the definition has no steps"));
    }
    // Return the graph - Purpose: Done
    Ok(walker.graph)
}
