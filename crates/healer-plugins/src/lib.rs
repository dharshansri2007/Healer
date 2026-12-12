pub mod builtins;
pub mod external;
pub mod protocol;

use builtins::{AuthorityR0Plugin, InitRacePlugin, ShapleyBlastPlugin, SheafGluingPlugin};
use external::{discover_external_plugins, SubprocessPlugin};
use protocol::{DiagnosticPlugin, PluginFinding, PluginMetadata, PluginRequest};
use std::path::Path;

pub struct PluginRegistry {
    plugins: Vec<Box<dyn DiagnosticPlugin>>,
}

impl PluginRegistry {
    pub fn load_default(plugins_dir: &Path) -> Self {
        let mut plugins: Vec<Box<dyn DiagnosticPlugin>> = vec![
            Box::new(SheafGluingPlugin),
            Box::new(AuthorityR0Plugin),
            Box::new(InitRacePlugin),
            Box::new(ShapleyBlastPlugin),
        ];
        for ext in discover_external_plugins(plugins_dir) {
            plugins.push(Box::new(ext));
        }
        Self { plugins }
    }

    pub fn list(&self) -> Vec<PluginMetadata> {
        self.plugins.iter().map(|p| p.metadata()).collect()
    }

    pub fn run_selected(
        &self,
        names: &[String],
        req: &PluginRequest,
    ) -> Result<Vec<PluginFinding>, String> {
        let mut out = Vec::new();
        let run_all = names.is_empty() || names.iter().any(|n| n == "all");
        for plugin in &self.plugins {
            let meta = plugin.metadata();
            if run_all || names.iter().any(|n| n == &meta.name) {
                out.push(plugin.analyze(req)?);
            }
        }
        if !run_all {
            for wanted in names {
                if !self.plugins.iter().any(|p| p.metadata().name == *wanted) {
                    return Err(format!("unknown plugin '{wanted}'"));
                }
            }
        }
        Ok(out)
    }

    pub fn run_adhoc(command: &str, timeout_ms: u64, req: &PluginRequest) -> Result<PluginFinding, String> {
        let p = SubprocessPlugin::adhoc(command, timeout_ms);
        p.analyze(req)
    }
}
