# Contributing to NetRecon

Thanks for your interest! Contributions are welcome.

## Getting set up

```bash
git clone https://github.com/zackg09/netrecon
cd netrecon
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
cp .env.example .env    # configure a local (Ollama) or cloud model
```

You'll also need `nmap` (required) and `nuclei` (optional, for web vuln
detection) on your PATH.

## Running tests

```bash
python -m py_compile netrecon/*.py
python tests/test_scope.py
```

## Guidelines

- **Keep it assessment-only.** NetRecon identifies and reports vulnerabilities;
  it does not exploit them. PRs that add exploitation, credential attacks, or
  DoS behavior will not be merged.
- **Respect the scope guard.** Every tool that touches the network must go
  through `scope.assert_in_scope()`. Never add a network action that bypasses it.
- Match the existing style; keep functions small and documented.
- Open an issue to discuss larger changes before writing them.

## Good first issues

- Additional ARP-table formats / platforms
- More MAC-vendor coverage and device classification
- Scan history + diffing ("what changed since last scan")
- Discord / webhook alerting
