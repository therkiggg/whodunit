```markdown
# whodunit

A terminal-based diagnostic tool designed to trace the causal chain behind a Linux process.

## Overview

In a Linux environment, understanding the relationship between running processes is essential for troubleshooting. While tools like `htop` or `ps` display process lists and hierarchies, they often lack a focused, interactive view that traces a specific process back to its root ancestor.

`whodunit` addresses this by providing a dedicated Terminal User Interface (TUI) that traverses the `/proc` filesystem. Starting from a target Process ID (PID), it walks up the parent process ID (PPID) chain until it reaches the root (PID 1), visually rendering the entire ancestry in a structured, indented list.

## Installation

Ensure that you have the Rust toolchain installed on your system. 

Clone the repository and build the binary using Cargo:

```bash
cargo build --release
```

The executable will be available at ./whodunit.

Usage

To trace a process, use the trace subcommand followed by the target PID:

```bash
whodunit trace <PID>
```

For example, to inspect the ancestry of your current shell session, you can pass the shell's PID:

```bash
whodunit trace $$
```

Alternatively, you can find the PID of a specific service or application using pgrep and pass it to the tool:

```bash
whodunit trace $(pgrep -n sshd)
```

Interface

The interface displays the process chain from the root ancestor down to the target process. Each line includes:

· PID: The Process ID.
· PPID: The Parent Process ID.
· COMM: The command name associated with the process.
· CMDLINE: The complete command-line arguments used to invoke the process.

The target process is marked with a yellow indicator (▶) at the end of the chain.

Keybindings

· q or Esc: Exit the application.

Technical Details

· Language: Rust
· Key Libraries:
  · ratatui for Terminal User Interface rendering.
  · crossterm for cross-platform terminal manipulation.
  · procfs for parsing the Linux /proc virtual filesystem.
  · clap for command-line argument parsing.

"The tool leverages the  procfs  crate to query process information. For each PID in the chain, it uses  Process::new()  to automatically parse  /proc/[pid]/stat  and  /proc/[pid]/cmdline , extracting fields like PPID and command-line arguments."

Roadmap

Future versions will introduce additional interactive features, including:

· Vertical scrolling through long process chains.
· Manual refresh to capture dynamic process changes.
· Detailed forensic panels (CWD, executable path, memory usage).