use crate::protocol::{DiagnosticPlugin, PluginFinding, PluginMetadata, PluginRequest};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalPluginManifest {
    pub name: String,
    pub language: String,
    pub description: String,
    pub command: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    5000
}

pub struct SubprocessPlugin {
    pub manifest: ExternalPluginManifest,
    pub base_dir: PathBuf,
}

impl SubprocessPlugin {
    pub fn from_manifest_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read plugin manifest {}: {e}", path.display()))?;
        let manifest: ExternalPluginManifest = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid plugin manifest {}: {e}", path.display()))?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
        Ok(Self { manifest, base_dir })
    }

    pub fn adhoc(command: impl Into<String>, timeout_ms: u64) -> Self {
        let cmd = command.into();
        Self {
            manifest: ExternalPluginManifest {
                name: format!("exec:{cmd}"),
                language: "external".into(),
                description: "Ad-hoc polyglot stdio plugin".into(),
                command: cmd,
                timeout_ms: timeout_ms.max(50),
            },
            base_dir: PathBuf::from("."),
        }
    }
}

impl DiagnosticPlugin for SubprocessPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            name: self.manifest.name.clone(),
            language: self.manifest.language.clone(),
            kind: "external-stdio".into(),
            description: self.manifest.description.clone(),
        }
    }

    fn analyze(&self, req: &PluginRequest) -> Result<PluginFinding, String> {
        let payload = serde_json::to_vec(req).map_err(|e| format!("serialize error: {e}"))?;
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&self.manifest.command)
            .current_dir(&self.base_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn plugin '{}': {e}", self.manifest.name))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&payload)
                .map_err(|e| format!("failed writing stdin to '{}': {e}", self.manifest.name))?;
        }

        let deadline = Instant::now() + Duration::from_millis(self.manifest.timeout_ms.max(50));
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(format!(
                            "plugin '{}' timed out after {}ms (fail-closed)",
                            self.manifest.name, self.manifest.timeout_ms
                        ));
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("wait error on '{}': {e}", self.manifest.name));
                }
            }
        }

        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed collecting output from '{}': {e}", self.manifest.name))?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(format!("plugin '{}' exited non-zero: {}", self.manifest.name, err.trim()));
        }

        let mut finding: PluginFinding = serde_json::from_slice(&output.stdout).map_err(|e| {
            format!(
                "plugin '{}' returned invalid PluginFinding JSON: {e}",
                self.manifest.name
            )
        })?;
        // Enforce hard advisory-only invariant regardless of what the external plugin printed
        finding.advisory_only = true;
        Ok(finding)
    }
}

/// Discovers all `plugins/*/plugin.json` manifests inside `dir`.
pub fn discover_external_plugins(dir: &Path) -> Vec<SubprocessPlugin> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let manifest_path = entry.path().join("plugin.json");
        if manifest_path.is_file() {
            if let Ok(plugin) = SubprocessPlugin::from_manifest_file(&manifest_path) {
                found.push(plugin);
            }
        }
    }
    found.sort_by(|a, b| a.manifest.name.cmp(&b.manifest.name));
    found
}
