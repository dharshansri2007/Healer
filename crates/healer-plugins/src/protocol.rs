use healer_graph::dual_cut::WorkflowGraph;
use healer_prover::bmc::CandidateAction;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PLUGIN_SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginMetadata {
    pub name: String,
    pub language: String,
    pub kind: String, // "builtin-rust" or "external-stdio"
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginRequest {
    pub schema_version: String,
    pub workflow_name: Option<String>,
    pub graph: Option<WorkflowGraph>,
    pub candidate_actions: Vec<CandidateAction>,
    pub raw_tx_hex: Option<String>,
    pub trace_jsonl_path: Option<String>,
}

impl PluginRequest {
    pub fn empty() -> Self {
        Self {
            schema_version: PLUGIN_SCHEMA_VERSION.to_string(),
            workflow_name: None,
            graph: None,
            candidate_actions: Vec::new(),
            raw_tx_hex: None,
            trace_jsonl_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginFinding {
    pub plugin_name: String,
    pub language: String,
    /// Hard architectural invariant: plugins are strictly diagnostic and never override formal verdicts.
    pub advisory_only: bool,
    pub severity: String, // "info" | "low" | "medium" | "high" | "critical"
    pub score: f64,
    pub summary: String,
    pub details: Value,
}

pub trait DiagnosticPlugin {
    fn metadata(&self) -> PluginMetadata;
    fn analyze(&self, req: &PluginRequest) -> Result<PluginFinding, String>;
}
