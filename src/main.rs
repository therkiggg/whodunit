use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use procfs::process::Process;
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph},
    Terminal,
};
use std::io::stdout;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "whodunit", version, about = "Trace the causal chain behind a Linux process")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Trace the ancestor chain of a PID (root ancestor -> target)
    Trace {
        /// Target PID
        pid: i32,
    },
}

/// One node in the causal chain.
struct ChainEntry {
    pid: i32,
    ppid: i32,
    comm: String,
    cmdline: String,
    depth: usize,
}

/// The juicy stuff we pull from /proc when you hit Enter
struct ProcDetails {
    cwd: String,
    exe: String,
    state: String,
    rss_mb: f64,
}

/// Application state
struct App {
    chain: Vec<ChainEntry>,
    target: i32,
    list_state: ListState,
    show_details: bool,
    details: Option<ProcDetails>,
}

impl App {
    fn new(target: i32) -> Result<Self> {
        let chain = build_chain(target)?;
        let mut list_state = ListState::default();
        
        if !chain.is_empty() {
            list_state.select(Some(chain.len() - 1));
        }

        Ok(Self {
            chain,
            target,
            list_state,
            show_details: false,
            details: None,
        })
    }

    fn refresh(&mut self) {
        if let Ok(new_chain) = build_chain(self.target) {
            self.chain = new_chain;
            let current_selection = self.list_state.selected().unwrap_or(0);
            if self.chain.is_empty() {
                self.list_state.select(None);
                self.show_details = false;
                self.details = None;
            } else if current_selection >= self.chain.len() {
                self.list_state.select(Some(self.chain.len() - 1));
            }
        }
    }

    fn next(&mut self) {
        if self.chain.is_empty() { return; }
        let i = match self.list_state.selected() {
            Some(i) => if i >= self.chain.len() - 1 { 0 } else { i + 1 },
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    fn previous(&mut self) {
        if self.chain.is_empty() { return; }
        let i = match self.list_state.selected() {
            Some(i) => if i == 0 { self.chain.len() - 1 } else { i - 1 },
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    /// pull some fresh forensics for the selected pid
    fn toggle_details(&mut self) {
        if self.show_details {
            self.show_details = false;
            self.details = None;
            return;
        }

        if let Some(idx) = self.list_state.selected() {
            if let Some(entry) = self.chain.get(idx) {
                if let Ok(proc) = Process::new(entry.pid) {
                    // sometimes cwd or exe is gone, because the process died while we were looking at it. classic.
                    let cwd = proc.cwd().map(|p| p.display().to_string()).unwrap_or_else(|_| "?? (deleted or no perm)".to_string());
                    let exe = proc.exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "?? (deleted or no perm)".to_string());
                    
                    // the 'state' is just a single char like 'S', 'R', 'Z'. let's make it look less cryptic.
                    let state_char = proc.stat().map(|s| s.state).unwrap_or('?');
                    let state = match state_char {
                        'R' => "Running",
                        'S' => "Sleeping",
                        'D' => "Uninterruptible Sleep",
                        'Z' => "Zombie (brains...)",
                        'T' => "Stopped",
                        _ => "Unknown",
                    }.to_string();

                    // rss is in pages, not bytes. multiply by page size (usually 4kb) then to mb. linux is weird.
                    let rss_mb = proc.stat().map(|s| (s.rss as f64 * 4.0) / 1024.0).unwrap_or(0.0);

                    self.details = Some(ProcDetails { cwd, exe, state, rss_mb });
                    self.show_details = true;
                }
            }
        }
    }
}

/// Walk /proc upward from `pid` following ppid until we hit pid 1 or 0.
fn build_chain(pid: i32) -> Result<Vec<ChainEntry>> {
    let mut entries = Vec::new();
    let mut current = Some(pid);
    let mut guard = 0;

    while let Some(p) = current {
        if p <= 0 || guard > 64 {
            break;
        }
        let proc = match Process::new(p) {
            Ok(pr) => pr,
            Err(_) => break, 
        };
        let stat = match proc.stat() {
            Ok(s) => s,
            Err(_) => break,
        };
        
        let cmdline = proc.cmdline().unwrap_or_default().join(" ");
        let cmdline = if cmdline.is_empty() {
            format!("[{}]", stat.comm)
        } else {
            cmdline
        };

        entries.push(ChainEntry {
            pid: p,
            ppid: stat.ppid,
            comm: stat.comm.clone(),
            cmdline,
            depth: 0,
        });

        current = if stat.ppid == p { None } else { Some(stat.ppid) };
        guard += 1;
    }

    entries.reverse();
    let n = entries.len();
    for (i, e) in entries.iter_mut().enumerate() {
        e.depth = if n == 0 { 0 } else { i };
    }
    Ok(entries)
}

fn run_tui(pid: i32) -> Result<()> {
    let mut app = App::new(pid)?;

    enable_raw_mode()?;
    let mut out = stdout();
    execute!(out, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(out);
    let mut terminal = Terminal::new(backend)?;

    let res = run_app(&mut terminal, &mut app);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}

fn run_app<B: ratatui::backend::Backend>(
    terminal: &mut Terminal<B>,
    app: &mut App,
) -> Result<()> {
    loop {
        terminal.draw(|f| {
            // if the details pane is open, we shrink the main list to make room
            let constraints = if app.show_details {
                vec![Constraint::Length(3), Constraint::Percentage(60), Constraint::Percentage(40), Constraint::Length(1)]
            } else {
                vec![Constraint::Length(3), Constraint::Min(1), Constraint::Length(0), Constraint::Length(1)]
            };

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints(constraints)
                .split(f.area());

            let header = Paragraph::new(Line::from(vec![
                Span::styled("whodunit", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                Span::raw(format!("  trace {}  ", app.target)),
                Span::styled(format!("[{} nodes]", app.chain.len()), Style::default().fg(Color::DarkGray)),
            ]))
            .block(Block::default().borders(Borders::ALL));
            f.render_widget(header, chunks[0]);

            let items: Vec<ListItem> = app.chain.iter().map(|e| {
                let indent = "  ".repeat(e.depth);
                let marker = if e.pid == app.target { "▶ " } else { "  " };
                let line = Line::from(vec![
                    Span::raw(indent),
                    Span::styled(marker, Style::default().fg(Color::Yellow)),
                    Span::styled(format!("{:>6} ", e.pid), Style::default().fg(Color::Green)),
                    Span::raw(format!("(ppid {:>6}) ", e.ppid)),
                    Span::styled(e.comm.clone(), Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw("  "),
                    Span::styled(e.cmdline.clone(), Style::default().fg(Color::DarkGray)),
                ]);
                ListItem::new(line)
            }).collect();

            let list = List::new(items)
                .block(Block::default().borders(Borders::ALL).title(" causal chain "))
                .highlight_style(Style::default().bg(Color::DarkGray).add_modifier(Modifier::BOLD))
                .highlight_symbol(">> ");
            
            f.render_stateful_widget(list, chunks[1], &mut app.list_state);

            // draw the details panel if toggled
            if app.show_details {
                if let Some(details) = &app.details {
                    let text = vec![
                        Line::from(vec![
                            Span::styled(" CWD:  ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                            Span::raw(&details.cwd),
                        ]),
                        Line::from(vec![
                            Span::styled(" EXE:  ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                            Span::raw(&details.exe),
                        ]),
                        Line::from(vec![
                            Span::styled(" State:", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                            Span::raw(format!(" {} ", details.state)),
                        ]),
                        Line::from(vec![
                            Span::styled(" RSS:  ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                            Span::raw(format!(" {:.2} MB", details.rss_mb)),
                        ]),
                    ];
                    let p = Paragraph::new(text)
                        .block(Block::default().borders(Borders::ALL).title(" forensics "));
                    f.render_widget(p, chunks[2]);
                }
            }

            let help = Paragraph::new("q: quit | j/k: scroll | r: refresh | enter: inspect")
                .style(Style::default().fg(Color::DarkGray));
            f.render_widget(help, chunks[3]);
        })?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                        KeyCode::Char('j') | KeyCode::Down => app.next(),
                        KeyCode::Char('k') | KeyCode::Up => app.previous(),
                        KeyCode::Char('r') => app.refresh(),
                        KeyCode::Enter => app.toggle_details(),
                        _ => {}
                    }
                }
            }
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Trace { pid } => run_tui(pid)?,
    }
    Ok(())
}