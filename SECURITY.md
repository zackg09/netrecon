# Security & Responsible Use

## Authorized use only

NetRecon is a **network vulnerability assessment** tool. Scanning networks you
do not own or lack **explicit written permission** to test is illegal in most
jurisdictions (e.g. the U.S. Computer Fraud and Abuse Act and equivalents
elsewhere).

Only point NetRecon at:
- a network you own, or
- a network you have documented authorization to assess.

You are solely responsible for how you use this tool.

## What NetRecon does and does not do

- It performs **host discovery, service enumeration, and known-vulnerability
  detection** (via nmap and nuclei). It **identifies and reports** issues.
- It does **not** exploit vulnerabilities, brute-force credentials, perform
  denial-of-service, or take any action intended to gain unauthorized access.
- The authorized scope is **enforced in code** (`netrecon/scope.py`): tools
  refuse any target outside the CIDR ranges you configure.

## Reporting a vulnerability in NetRecon

If you find a security issue in NetRecon itself, please open a private report
via GitHub Security Advisories (or email the maintainer) rather than a public
issue. Include steps to reproduce and the affected version.
