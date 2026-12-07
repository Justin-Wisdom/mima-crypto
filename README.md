# A1-36 Low-Altitude Aircraft IoT Cryptographic Terminal

A National Cryptography Competition semifinal project focused on cryptographic protection and communication for UAV IoT terminals. The source includes Rust cryptographic algorithms and key management, ground-station/terminal components, and a web visualization demo.

## Layout

- `crates/`: Rust algorithms, protocol, and terminal components.
- `webviz/`: ground-station visualization and communication demo.
- `benchmarks/`: benchmark scripts and summaries.
- `deploy/`: deployment helpers.

Configure Rust and the local simulation environment according to the component documentation. Provide device addresses, login credentials, and keys locally; never commit real values. This release excludes competition device keys, runtime logs, recordings, and workstation-specific configuration.
