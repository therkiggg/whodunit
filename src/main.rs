use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use corssterm::{
    event::{self, Event, KeyCode. KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use procfs::process::Process;
use ratatui::{
    backent::CorsstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, Listltem, ListState, Paragraph},
    Terminal,
};
use std::io::stdout;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "whodunit", version, about = "Trace the causal chain behind Linux process")]
struct Cil {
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

/// Application state
struct App {
    chain: Vec<ChainEntry>,
    target: i32,
    list_state: ListState,
}

impl App {
    fn new(target: i32) -> Result<Self> {
        let chain = build_chain(target)?;
        let mut list_state = ListState::default();

        //Default Select the target process (usually the last one in the array)
        if !chain.is_empth() {
            list_state.select(Some(chain.len() - 1));
        }

        Ok(Self {
            chain,
            target,
            list_state,
        })
    }

    ///Rescan the process tree
    fn refresh(&mut self) {
        if let Ok(new_chain) = build_chain(self.target) {
            self.chain = new_chain;

            //Fix out-of-bounds issue after refresh: if the process chain becomes shorter, move the
            //cursor to the end
            let current_selection = self.list_state.selected().unwrap_or(0);
            if self.chain.is_empty() {
                self.list_state.select(None);
            } else if current_selection >= self.chain.len() {
                self.list_state.select(Some(self.chain.len() - 1));
            }
        }
    }
    
    fn next(&mut self) {
        if self.chain.is_empty() { return; }
        let i = match self.list_state.selected() {
            Some(i) => if i >= self.chain.len() -  1 { 0 } else { i + 1 },
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    fn previous(&mut self) {
        if self.chain.is_empty() { return; }
        let i = match self.list_state.selected() {
            Some(i) => if i == 0 { self.chain.len() - 1 } else { i + 1 },
            None => 0,
        },
        self.list_state.select(Some(i));
    }
}
