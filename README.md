# AVT — Autonomous Vigilance Terminal

AVT is a self-hosted security monitoring and incident response dashboard built with Rust and SQLite.

![AVT dashboard showing sample incidents, a threat map, network topology, and the Maya copilot](AVT-dashboard.png)

## Start AVT on Windows

The easiest way to try AVT is with Docker Desktop. You do **not** need to install Rust or Cargo on your computer.

1. Install and start [Docker Desktop](https://www.docker.com/products/docker-desktop/).
2. Download and extract the [AVT source ZIP](https://github.com/jriteshofficial/AVT/archive/refs/heads/main.zip).
3. Open the extracted project folder and double-click [start-avt.bat](start-avt.bat).
4. Wait for the first build to finish. AVT opens at <http://localhost:18080>; the starter window shows the first-account setup code.
5. To stop AVT, double-click [stop-avt.bat](stop-avt.bat). Your data remains saved for next time.

The first build needs internet access and may take a few minutes. Later starts reuse Docker's build cache. If you have already created an account, sign in with it instead of using a setup code.

The local setup listens only on this computer. Do not run `docker compose down -v` unless you intend to delete AVT's saved data.

## Features

- **Monitor:** manage assets, inspect network topology and health, check reachability and ports, and collect syslog or Windows/Sysmon events.
- **Connect:** integrate Suricata, Zeek, Wazuh, MISP, osquery, JSON webhooks, AWS CloudTrail and Azure Activity Log.
- **Investigate:** triage incidents, search threat activity, review ATT&CK context, and analyze files, e-mails and packet captures. AVT does not execute uploaded files or open links found in e-mails.
- **Respond:** assign and route incidents, create approval-based work orders, generate reports and configure on-call escalation.
- **Preserve:** keep hash-checked evidence records, audit activity, encrypted credentials and passphrase-protected backups.
- **Practice:** use Detection Lab exercises, attack replay and network simulations.

Some integrations and features need extra credentials or system permissions. Review external-provider settings before enabling them.

## How it works

AVT receives information from the dashboard, local checks and configured integrations. Detection rules turn relevant events into incidents. The Rust service stores application data in SQLite, presents findings in the web dashboard, and records evidence with a hash-based custody history. Notifications and response actions follow the configured approval process.

## Start on Linux or macOS

Install Docker Engine or Docker Desktop, then run these commands from the extracted project folder:

```sh
docker compose -f compose.local.yml up --build
```

Open <http://localhost:18080>. Stop AVT with **Ctrl+C** or run:

```sh
docker compose -f compose.local.yml down
```

The named Docker volume is retained when AVT stops.

## Optional: build and test from source

Install the latest stable Rust toolchain from [rustup.rs](https://rustup.rs). On Windows, also install the Visual Studio C++ Build Tools with **Desktop development with C++**. Then, from the project folder:

```sh
cargo test --locked
cargo build --release
```

Run the built application with `.\target\release\avt.exe` on Windows or `./target/release/avt` on Linux/macOS. Cargo is only needed for building and testing; it is not needed for the Docker quick start.

## Data and safety

The local Docker setup stores AVT data in a persistent volume and binds its web port to `127.0.0.1`. If you change the configuration to allow other computers to connect, place AVT behind HTTPS and protect it with suitable access controls. AVT is intended for learning and local deployments, not a high-volume enterprise SIEM; it has not had an independent security audit.

## License

This project is distributed under the [MIT License](LICENSE).
