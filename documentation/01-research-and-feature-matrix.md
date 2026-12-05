# Phase 1: Technical study of the six reference systems

Study date: 2026-12-03. Sources are public repositories, READMEs, papers and vendor/press
publications. Nothing proprietary was accessed. Every OBSIDIAN NEXUS (ONX) module is a
**native implementation** of a concept, plus an **interchangeable connector** when a real,
documented integration surface exists.

## 1. Findings per system

### ARTEX
* **What the public record says.** Microsoft Threat Intelligence (Nov 2026) describes ARTEX as an
  *agentic AI framework abused by threat actors* (state-sponsored and financially motivated groups).
  Defensive content was published as the "ARTEX Signature Pack": Sigma (incl. behavioural correlation
  rules), Sentinel KQL, Suricata, Snort, osquery, YARA and a STIX 2.1 bundle. IOCs in the pack
  **expire after one year by design**; behavioural rules do not expire.
* **No public product/repository** named ARTEX for threat intelligence was found.
* **ONX decision.** The "ARTEX Intelligence" module is a *defensive* IOC/detection-content platform
  that follows the signature-pack model: STIX 2.1 import/export, IOC lifecycle with mandatory
  `valid_until` (expiry), KQL generation, Sigma rules, behavioural correlation. Any ARTEX
  signature pack (STIX bundle + Sigma) can be ingested directly by the existing importers.

### CAIRN
Two unrelated public projects carry the name:
1. **Cisco Talos CAIRN** (MIT): metadata-first hunting of *AI-integrated malware*. It builds
   detections around artefacts such as model-provider endpoints, API-key prefixes, embedded prompts
   and agent tool-call syntax, using VirusTotal metadata. Described by its authors as a research tool.
2. **oritera/Cairn** (AGPL-3.0): AI-agent pentest framework with a *blackboard architecture*
   (workers coordinate asynchronously through shared facts).
* **ONX decision.** The CAIRN module requested (investigation, timelines, entity graph, cases,
  evidence) is implemented natively. From Talos CAIRN we implement the **AI-artefact static
  detector** (LLM endpoints, key prefixes, prompt/tool-call markers) in Malware Analysis.
  From oritera/Cairn we adopt the **blackboard concept** (shared mission facts) in the mission
  orchestrator, without copying AGPL code (license incompatible with closed commercial use).
  A `cairn` connector adapter exists as an explicit, documented extension point.

### HexStrike AI (0x4m4/hexstrike-ai, MIT)
* MCP server + Flask REST API (default `:8888`) exposing 150+ security tools (nmap, nuclei,
  httpx, subfinder, amass, ...) to LLM clients.
* **Integration surface:** HTTP API of the local HexStrike server.
* **ONX decision.** Native **Tool Registry** (typed argument schemas, no shell, scope check,
  sandbox, history, parsers) plus a `hexstrike` connector that forwards an *already authorised*
  tool request to a HexStrike server. Scope and approval are enforced by ONX before forwarding.
  Implemented for nmap, nuclei, subfinder and amass: only the arguments ONX built are sent,
  shell-quoted, with HexStrike's defaults and recovery mode turned off.

### CyberStrikeAI (Ed1s0nZ, Go)
* AI-native security testing platform. ThreatBook acquired it and **removed the open-source
  repository (Nov 2026)** after documented abuse; only a closed enterprise edition remains, and
  ThreatBook warned against forks.
* **ONX decision.** No dependency on forks. Its role (agent-assisted hunting and analysis) is
  implemented natively as the **Threat Hunting / Detection Engineering** engine: Sigma-compatible
  rule evaluator, Sigma to KQL conversion, hunting analytics (lateral movement, encoded
  PowerShell, persistence, DNS tunnelling/beaconing), MITRE ATT&CK mapping, lab test bench.

### PentestGPT (GreyDGL, USENIX Security 2024)
* Three cooperating LLM sessions: **Reasoning** (lead tester), **Generation** (concrete steps),
  **Parsing** (condense tool output). State is a **Pentesting Task Tree (PTT)**. Research prototype.
* **ONX decision.** Native Pentest Workspace with a persisted PTT, a parsing layer (scanner output
  parsers: Nmap XML, Nuclei JSONL, ZAP JSON, httpx JSONL), and reasoning/generation done by the
  provider-agnostic LLM layer *or* deterministic rules when no model is configured. Findings carry
  an explicit `verification` state: `hypothesis`, `to_verify`, `confirmed`, `false_positive`.
  A finding cannot become `confirmed` without attached evidence.

### PentAGI (vxcontrol/pentagi, MIT, Go)
* Multi-agent autonomous pentest system: planning, research, execution in a sandboxed Docker
  environment, 20+ tools, autonomous and assistant modes; REST/GraphQL API.
* **ONX decision.** Native **Mission Orchestrator**: plan, decomposition, assignment to specialised
  agents, controlled execution, cross-analysis, retry/resume, history, human approval gates.
  A `pentagi` connector can submit an authorised flow to a PentAGI instance: the `pentagi_flow`
  tool, inside an active engagement, always after human approval, stopped by ONX when the
  engagement no longer allows it, at the emergency stop or at its time limit.

## 2. Feature correspondence matrix

Legend: **N** native ONX implementation, **C** connector to external system, **-** not applicable.

| Capability | ARTEX | CAIRN | HexStrike | CyberStrikeAI | PentestGPT | PentAGI | ONX module |
|---|---|---|---|---|---|---|---|
| IOC ingestion STIX/TAXII/MISP | x | | | | | | intelligence (N) + misp/taxii (C) |
| IOC expiry lifecycle | x | | | | | | intelligence (N) |
| KQL generation | x | | | x | | | intelligence + detection (N) |
| Sigma rules + tests | x | | | x | | | detection (N) |
| AI-artefact malware detection | | x (Talos) | | | | | forensics/malware (N) |
| Investigation, timeline, entity graph | | x | | | | | soc/investigations (N) |
| Blackboard shared facts | | x (oritera) | | | | x | agents/orchestrator (N) |
| Tool registry + sandboxed exec | | | x | x | | x | tools (N) + hexstrike (C) |
| MITRE ATT&CK mapping | x | | | x | x | | core/mitre (N) |
| Threat hunting analytics | | | | x | | | hunting (N) |
| Pentest task tree | | | | | x | | pentest (N) |
| Scanner output parsing | | | x | x | x | x | pentest/parsers (N) |
| Fact vs hypothesis findings | | | | | x | | pentest (N) |
| Multi-agent missions | | x | x | x | | x | agents (N) + pentagi (C) |
| Human approval of high impact | | | | | | x | core/approvals (N) |
| Reports | x | x | | x | x | x | reports (N) |

## 3. Integration constraints recorded
* CyberStrikeAI: no supported public source; no connector shipped.
* oritera/Cairn: AGPL; concept only, no code reuse.
* HexStrike / PentAGI: offensive frameworks. ONX connectors only send requests that already
  passed ONX scope, ROE and approval controls.
* Vendor SOC APIs (Sentinel, Defender XDR, Entra ID, CrowdStrike, ...): require tenant
  credentials. Adapters are implemented against documented endpoints; their state
  (`not_configured`, `configured`, `healthy`, `error`) and implementation level are shown in the
  Integrations Hub. Adapters that could not be exercised against a live tenant are marked so.

## Sources
* HexStrike AI: https://github.com/0x4m4/hexstrike-ai
* CyberStrikeAI removal: https://thehackernews.com/2026/11/threatbook-kills-open-source-version-of.html
* PentAGI: https://github.com/vxcontrol/pentagi
* PentestGPT paper: https://arxiv.org/html/2308.06782v2 and https://github.com/GreyDGL/PentestGPT
* ARTEX: https://microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse
  and https://securityaffairs.com/?p=203230
* CAIRN (Talos): https://aicybr.com/blog/cisco-talos-cairn-ai-malware-hunting ; oritera/Cairn: https://dev.co/security/open-source/cairn
