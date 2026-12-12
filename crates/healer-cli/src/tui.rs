use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::{Backend, CrosstermBackend},
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Tabs, Wrap},
    Frame, Terminal,
};
use serde_json::Value;
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunStatus {
    Ready,
    Pass,
    Alert,
    Error,
}

struct TargetEntry {
    label: String,
    args: Vec<String>,
}

pub struct App {
    active_tab: usize,
    fixtures_dir: PathBuf,
    plugins_dir: PathBuf,
    workflow_files: Vec<PathBuf>,
    list_state: ListState,
    status: RunStatus,
    status_banner: String,
    output_lines: Vec<Line<'static>>,
    scroll: u16,
}

impl App {
    pub fn new(fixtures_dir: PathBuf, plugins_dir: PathBuf) -> Self {
        let workflow_files = discover_workflows(&fixtures_dir);
        let mut list_state = ListState::default();
        list_state.select(Some(0));

        let mut app = Self {
            active_tab: 0,
            fixtures_dir,
            plugins_dir,
            workflow_files,
            list_state,
            status: RunStatus::Ready,
            status_banner: "Select a target on the left and press [Enter] or [r] to execute.".into(),
            output_lines: vec![
                Line::from(Span::styled(
                    "Welcome to HEALER v6.0 Interactive Console",
                    Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from("  • Tab [1] Verify (L1-L4)    : Dual-Cut Datalog + Z3 BMC formal verification"),
                Line::from("  • Tab [2] Severance (L5)    : Synthesize canonical 0x04 atomic nonce-burn txs"),
                Line::from("  • Tab [3] Active Probe      : Z3 CEGIS black-box policy & ERC-7730 collisions"),
                Line::from("  • Tab [4] Polyglot Plugins  : Run all 9 plugins (Rust, Python, Ada/SPARK, Haskell, Elixir, F*)"),
                Line::from(""),
                Line::from(Span::styled(
                    "Press [Enter] to run the highlighted item, [1-4] to switch tabs, [j/k] to scroll, [q] to quit.",
                    Style::default().fg(Color::Gray),
                )),
            ],
            scroll: 0,
        };
        app.clamp_selection();
        app
    }

    fn current_targets(&self) -> Vec<TargetEntry> {
        let pdir = self.plugins_dir.to_string_lossy().to_string();
        match self.active_tab {
            0 => self
                .workflow_files
                .iter()
                .map(|p| TargetEntry {
                    label: file_label(p),
                    args: vec!["verify".into(), "--workflow".into(), p.to_string_lossy().into()],
                })
                .collect(),
            1 => self
                .workflow_files
                .iter()
                .map(|p| TargetEntry {
                    label: format!("{} (Chains 1,10)", file_label(p)),
                    args: vec![
                        "sever".into(),
                        "--workflow".into(),
                        p.to_string_lossy().into(),
                        "--chains".into(),
                        "1,10".into(),
                    ],
                })
                .collect(),
            2 => {
                let mut targets = vec![
                    TargetEntry {
                        label: "CEGIS: flawed-transfer-only".into(),
                        args: vec!["probe-policy".into(), "--oracle".into(), "flawed-transfer-only".into()],
                    },
                    TargetEntry {
                        label: "CEGIS: naive-legacy".into(),
                        args: vec!["probe-policy".into(), "--oracle".into(), "naive-legacy".into()],
                    },
                    TargetEntry {
                        label: "External Python Policy (--cmd)".into(),
                        args: vec![
                            "probe-policy".into(),
                            "--cmd".into(),
                            "python3 harnesses/mock_external_policy.py".into(),
                        ],
                    },
                ];
                let erc_path = self.fixtures_dir.join("erc7730_hidden_amount.json");
                if erc_path.is_file() {
                    targets.push(TargetEntry {
                        label: "ERC-7730 Collision Probe".into(),
                        args: vec![
                            "probe-erc7730".into(),
                            "--descriptor".into(),
                            erc_path.to_string_lossy().into(),
                        ],
                    });
                }
                targets
            }
            _ => {
                let mut targets = vec![TargetEntry {
                    label: "List All Installed Plugins (9)".into(),
                    args: vec!["plugin".into(), "list".into(), "--plugins-dir".into(), pdir.clone()],
                }];
                for p in &self.workflow_files {
                    targets.push(TargetEntry {
                        label: format!("Run ALL 9 -> {}", file_label(p)),
                        args: vec![
                            "plugin".into(),
                            "run".into(),
                            "--names".into(),
                            "all".into(),
                            "--plugins-dir".into(),
                            pdir.clone(),
                            "--workflow".into(),
                            p.to_string_lossy().into(),
                        ],
                    });
                }
                targets
            }
        }
    }

    fn clamp_selection(&mut self) {
        let len = self.current_targets().len();
        if len == 0 {
            self.list_state.select(None);
        } else {
            let cur = self.list_state.selected().unwrap_or(0);
            self.list_state.select(Some(cur.min(len - 1)));
        }
    }

    fn switch_tab(&mut self, tab: usize) {
        self.active_tab = tab % 4;
        self.list_state.select(Some(0));
        self.clamp_selection();
        self.scroll = 0;
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.current_targets().len();
        if len == 0 {
            return;
        }
        let cur = self.list_state.selected().unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(len as isize) as usize;
        self.list_state.select(Some(next));
    }

    fn run_selected(&mut self) {
        let targets = self.current_targets();
        let Some(idx) = self.list_state.selected() else {
            return;
        };
        let Some(target) = targets.get(idx) else {
            return;
        };

        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                self.status = RunStatus::Error;
                self.status_banner = format!("Failed to locate healer-cli binary: {e}");
                return;
            }
        };

        self.scroll = 0;
        match Command::new(exe).args(&target.args).output() {
            Ok(out) => {
                let code = out.status.code().unwrap_or(2);
                let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                let stderr = String::from_utf8_lossy(&out.stderr).to_string();

                self.status = match code {
                    0 => RunStatus::Pass,
                    1 => RunStatus::Alert,
                    _ => RunStatus::Error,
                };
                self.status_banner = format!(
                    "Ran `{}` -> exit code {} ({})",
                    target.label,
                    code,
                    match self.status {
                        RunStatus::Pass => "PASS / COMPLETED",
                        RunStatus::Alert => "VIOLATION / BYPASS DETECTED",
                        RunStatus::Error => "ERROR",
                        RunStatus::Ready => "READY",
                    }
                );

                self.output_lines = if self.active_tab == 3 && target.args.get(1).map(String::as_str) == Some("run") {
                    format_plugin_findings(&stdout, &stderr)
                } else {
                    format_generic_output(&stdout, &stderr)
                };
            }
            Err(e) => {
                self.status = RunStatus::Error;
                self.status_banner = format!("Execution failed: {e}");
                self.output_lines = vec![Line::from(Span::styled(
                    format!("Error spawning command: {e}"),
                    Style::default().fg(Color::Red),
                ))];
            }
        }
    }
}

fn discover_workflows(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json") {
                let name = file_label(&p);
                if !name.starts_with("erc7730") {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

fn file_label(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| p.display().to_string())
}

fn format_plugin_findings(stdout: &str, stderr: &str) -> Vec<Line<'static>> {
    if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(stdout.trim()) {
        let mut lines = Vec::new();
        for item in items {
            let name = item.get("plugin_name").and_then(Value::as_str).unwrap_or("unknown");
            let lang = item.get("language").and_then(Value::as_str).unwrap_or("?");
            let sev = item.get("severity").and_then(Value::as_str).unwrap_or("info");
            let score = item.get("score").and_then(Value::as_f64).unwrap_or(0.0);
            let summary = item.get("summary").and_then(Value::as_str).unwrap_or("");

            let sev_color = match sev {
                "critical" | "high" => Color::Red,
                "medium" => Color::Yellow,
                "low" => Color::Cyan,
                _ => Color::Green,
            };

            lines.push(Line::from(vec![
                Span::styled(
                    format!(" [{:<8}] ", sev.to_uppercase()),
                    Style::default().fg(Color::Black).bg(sev_color).add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                Span::styled(
                    name.to_string(),
                    Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("  ({lang})  score={score:.2}"), Style::default().fg(Color::DarkGray)),
            ]));
            lines.push(Line::from(format!("   {summary}")));
            if let Some(details) = item.get("details") {
                lines.push(Line::from(Span::styled(
                    format!("   details: {details}"),
                    Style::default().fg(Color::Gray),
                )));
            }
            lines.push(Line::from(""));
        }
        return lines;
    }
    format_generic_output(stdout, stderr)
}

fn format_generic_output(stdout: &str, stderr: &str) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for raw in stdout.lines().chain(stderr.lines()) {
        let style = if raw.contains("[FAIL]") || raw.contains("VIOLATION") || raw.contains("ERROR") {
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
        } else if raw.contains("[PASS]") || raw.contains("post_severance_z3_safe\": true") {
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)
        } else if raw.contains("delegation_installed") || raw.contains("erc20_allowance_granted") || raw.contains("converged_formula") {
            Style::default().fg(Color::Yellow)
        } else if raw.trim_start().starts_with('"') {
            Style::default().fg(Color::White)
        } else {
            Style::default().fg(Color::Gray)
        };
        lines.push(Line::from(Span::styled(raw.to_string(), style)));
    }
    if lines.is_empty() {
        lines.push(Line::from(Span::styled("(no output)", Style::default().fg(Color::DarkGray))));
    }
    lines
}

pub fn draw_ui(f: &mut Frame, app: &mut App) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Top tab bar
            Constraint::Min(8),    // Main split view
            Constraint::Length(3), // Bottom footer with attribution
        ])
        .split(f.area());

    let titles: Vec<Line> = [
        " [1] Verify (L1-L4) ",
        " [2] Severance (L5) ",
        " [3] Active Probe ",
        " [4] Polyglot Plugins ",
    ]
    .into_iter()
    .map(Line::from)
    .collect();

    let tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" HEALER v6.0 — Formal Verification, Active Probing & Polyglot Console "),
        )
        .select(app.active_tab)
        .style(Style::default().fg(Color::DarkGray))
        .highlight_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    f.render_widget(tabs, outer[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(34), Constraint::Percentage(66)])
        .split(outer[1]);

    let targets = app.current_targets();
    let items: Vec<ListItem> = targets
        .iter()
        .map(|t| ListItem::new(format!(" {}", t.label)))
        .collect();

    let left_title = match app.active_tab {
        0 => " Workflows (Verify) ",
        1 => " Workflows (Sever) ",
        2 => " Probe Targets ",
        _ => " Polyglot Plugins (9) ",
    };

    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(left_title))
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶");
    f.render_stateful_widget(list, body[0], &mut app.list_state);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5)])
        .split(body[1]);

    let banner_color = match app.status {
        RunStatus::Ready => Color::Cyan,
        RunStatus::Pass => Color::Green,
        RunStatus::Alert => Color::Red,
        RunStatus::Error => Color::Yellow,
    };

    let status_box = Paragraph::new(Line::from(Span::styled(
        format!(" {}", app.status_banner),
        Style::default().fg(banner_color).add_modifier(Modifier::BOLD),
    )))
    .block(Block::default().borders(Borders::ALL).title(" Verdict / Status "));
    f.render_widget(status_box, right[0]);

    let output_box = Paragraph::new(app.output_lines.clone())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Live Output (scroll: {}) ", app.scroll)),
        )
        .wrap(Wrap { trim: false })
        .scroll((app.scroll, 0));
    f.render_widget(output_box, right[1]);

    let footer = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
        .split(outer[2]);

    let keys = Paragraph::new(Line::from(vec![
        Span::styled(" [1-4]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw(" Tabs  "),
        Span::styled("[↑/↓]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw(" Select  "),
        Span::styled("[Enter/r]", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
        Span::raw(" Run  "),
        Span::styled("[j/k]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw(" Scroll  "),
        Span::styled("[q]", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
        Span::raw(" Quit"),
    ]))
    .block(Block::default().borders(Borders::ALL));
    f.render_widget(keys, footer[0]);

    let credit = Paragraph::new(Line::from(vec![
        Span::styled(" HEALER v6.0 ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw("• "),
        Span::styled(
            "Built by Sri Dharshan",
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        ),
    ]))
    .block(Block::default().borders(Borders::ALL));
    f.render_widget(credit, footer[1]);
}

fn event_loop<B: Backend>(terminal: &mut Terminal<B>, app: &mut App) -> io::Result<()> {
    loop {
        terminal.draw(|f| draw_ui(f, app))?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                    KeyCode::Char('1') => app.switch_tab(0),
                    KeyCode::Char('2') => app.switch_tab(1),
                    KeyCode::Char('3') => app.switch_tab(2),
                    KeyCode::Char('4') => app.switch_tab(3),
                    KeyCode::Tab => app.switch_tab(app.active_tab + 1),
                    KeyCode::Up => app.move_selection(-1),
                    KeyCode::Down => app.move_selection(1),
                    KeyCode::Enter | KeyCode::Char('r') => app.run_selected(),
                    KeyCode::Char('j') | KeyCode::PageDown => app.scroll = app.scroll.saturating_add(3),
                    KeyCode::Char('k') | KeyCode::PageUp => app.scroll = app.scroll.saturating_sub(3),
                    _ => {}
                }
            }
        }
    }
}

pub fn run_tui(fixtures_dir: PathBuf, plugins_dir: PathBuf) -> Result<(), String> {
    enable_raw_mode().map_err(|e| format!("raw mode failed: {e}"))?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).map_err(|e| format!("enter alt screen failed: {e}"))?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).map_err(|e| format!("terminal init failed: {e}"))?;

    let mut app = App::new(fixtures_dir, plugins_dir);
    let res = event_loop(&mut terminal, &mut app);

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    res.map_err(|e| format!("TUI loop error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[test]
    fn tui_renders_dashboard_and_footer_attribution_cleanly() {
        let mut app = App::new(PathBuf::from("../../fixtures"), PathBuf::from("../../plugins"));
        let backend = TestBackend::new(120, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw_ui(f, &mut app)).unwrap();

        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(rendered.contains("HEALER v6.0"));
        assert!(rendered.contains("Built by Sri Dharshan"));
        assert!(rendered.contains("Verify (L1-L4)"));
        assert!(rendered.contains("Polyglot Plugins"));
    }
}
