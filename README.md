# NetRecon

**An AI-driven, scope-guarded network vulnerability scanner with a live 3D map.**

![Python](https://img.shields.io/badge/python-3.9+-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Assessment only](https://img.shields.io/badge/mode-assessment%20only-success)

NetRecon discovers every device on your network, spins up AI worker agents that
assess each host in parallel, and detects known vulnerabilities — then shows the
whole thing as a live 3D command center in your browser. It runs locally and
works with a **free local model (Ollama)** or any cloud provider.

It **identifies and proves** issues. It does **not** exploit them. The authorized
scope is enforced in code, so it physically refuses to touch anything outside the
network you point it at.

> _Add a screenshot or GIF of the 3D map here — it's the best demo._
> `docs/demo.gif`

---

## ⚠️ Authorized use only

Only scan networks you **own** or have **explicit written permission** to test.
Unauthorized scanning is illegal in most places. See [SECURITY.md](SECURITY.md).

---

## Features

- **Finds everything** — ARP-based discovery catches devices that ignore ping
  (phones, IoT), labeled by vendor from an offline MAC database.
- **AI agents in parallel** — a root planner spawns a worker per host that
  enumerates services, runs vuln detection, and records findings with severity.
- **Real detection** — nmap service/version + NSE vuln scripts, plus
  [nuclei](https://github.com/projectdiscovery/nuclei) templates for known CVEs.
- **Three views** — a terminal dashboard, a plain CLI, and a **live 3D browser
  map** (orchestrator core + worker drones + findings bursting by severity).
- **Runs free & local** — point it at [Ollama](https://ollama.com); no signup,
  no API cost. Or use any OpenAI-compatible cloud provider.
- **Safe by design** — scope allowlist enforced in code; assessment-only.
- **Cross-platform** — macOS, Linux, and Windows.

## Install

```bash
git clone https://github.com/zackg09/netrecon
cd netrecon
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
```

Install the scanners it drives:

| Tool | Required? | macOS | Debian/Ubuntu |
|------|-----------|-------|----------------|
| nmap | yes | `brew install nmap` | `sudo apt install nmap` |
| nuclei | optional (web CVEs) | `brew install nuclei` | [releases](https://github.com/projectdiscovery/nuclei/releases) |

## Configure

```bash
cp .env.example .env
```

Pick **one** model option in `.env`:

- **Local (free):** install Ollama, `ollama pull qwen2.5`, then set
  `LLM_BASE_URL=http://localhost:11434/v1` and `LLM_MODEL=qwen2.5`.
- **Cloud:** set `LLM_API_KEY` (and `LLM_MODEL`, plus `LLM_BASE_URL` for non-OpenAI
  providers like OpenRouter or Vercel AI Gateway).

Set `SCOPE` to your own subnet (find it: macOS `ipconfig getifaddr en0`,
Linux `ip -4 addr`).

## Usage

```bash
netrecon --scope 192.168.1.0/24      # terminal dashboard + 3D map (press 'o' to open)
netrecon web  --scope 192.168.1.0/24 # only the 3D browser map
netrecon scan --scope 192.168.1.0/24 # plain terminal output
```

The TUI's splash and sidebar link to the 3D map at `http://127.0.0.1:8787`.

**Useful flags:** `--concurrency N` (parallel hosts), `--full` (all 65535 ports),
`--max-hosts N`, `--port N`, `--no-web`. For the most complete discovery, run
with `sudo` so nmap can do a raw ARP sweep.

## How it works

```
root planner ──discover_hosts (ARP)──► [ host list + vendors ]
     │
     └─assess_hosts──► worker ×N (parallel)
                         ├─ scan_host   (nmap -sV)
                         ├─ run_nuclei  (known CVEs)
                         ├─ vuln_scan   (nmap NSE)
                         └─ record_finding (severity + evidence)
```

| File | Role |
|------|------|
| `netrecon/scope.py` | safety core — the in-code allowlist |
| `netrecon/tools.py` | cross-platform discovery, scans, vuln detection |
| `netrecon/oui.py` | offline MAC → vendor lookup |
| `netrecon/agent.py` | root planner + parallel worker sub-agents |
| `netrecon/tui.py` | terminal dashboard (Textual) |
| `netrecon/web.py` + `webapp.html` | live 3D browser map (SSE + Three.js) |

## Roadmap

- Scan history + diffing ("what changed since last scan")
- Alerting (Discord / webhook) on new devices and findings
- Always-on Raspberry Pi mode with a phone dashboard
- Plain-English triage and remediation guidance

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Keep it assessment-only and respect the
scope guard.

## License

MIT — see [LICENSE](LICENSE).
