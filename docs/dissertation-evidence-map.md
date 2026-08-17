# Project Gandiva dissertation evidence map

This map supports the refined dissertation document `Project_Gandiva_Dissertation_Draft.docx`.
It records repository evidence for technical claims in Chapters 3–6. It does
not substitute for academic literature, authorised empirical evaluation, or
researcher verification. The working tree contains post-tag Web UI, packaging,
storage, traffic-status, and progress changes; claims about those components
therefore have high source/test confidence but are not attributed to the
`gandiva-detection-matrix-v2.1-stable` tag unless explicitly stated.

| Dissertation section | Technical claim | Source file/module | Test evidence | Git commit/tag | Evidence confidence |
|---|---|---|---|---|---|
| 1.2–1.5 Research definition | The research question, aim and six objectives reproduce the approved proposal/ethics wording. | `ethics/Yaswanth Surya C Proposal.docx`; `ethics/Checklist-195466.pdf` | Not applicable | Authoritative research records | Verified |
| 3.1 and 3.5 Methodology | The approved method is design-and-development followed by controlled laboratory evaluation using intentionally vulnerable applications and test systems. | approved proposal; `ethics/Checklist-195466.pdf`, pp. 2, 5 | Repository tests establish software validation only | Authoritative research records | Verified; empirical results absent |
| 3.1 Research approach | Development progressed through tagged collector, reporting, matrix, audit, and semantic-refinement milestones. | Git history; `README.md` | Full regression suite provides current-state validation | `bf9bf4c`, `b7130f9`, `c455e8f`, `84e838c`, `6c2f702`, `f49e217`, `cf7b573`, `4edd040`, `23f26fe` | Verified |
| 3.2 Requirements | One IP, hostname, or HTTP(S) URL is validated before scanning. | `gandiva/core/target.py`; `gandiva/main.py` | `tests/test_target.py`; Web invalid-target tests | v2.1 stable tag plus working-tree UI integration | Verified |
| 3.3 Technical method | CLI and Web UI ultimately call the canonical `discover_target()` orchestration. | `gandiva/main.py`; `gandiva/web/scan_manager.py`; `gandiva/core/scanner.py` | `tests/test_web_ui.py`; `tests/test_v21_scanner_integration.py` | Stable scanner; working-tree async UI | Verified |
| 3.4 Data collection | The unified result separates services, HTTP, TLS, traffic, findings, vulnerabilities, correlations, and provider status. | `gandiva/core/scanner.py`; models | scanner, reporting, correlation and intelligence tests | v2.1 stable plus traffic-status refinement | Verified |
| 3.4 Data minimisation | Sensitive values are recursively redacted and traffic authentication evidence is stored as presence metadata. | `gandiva/utils/redaction.py`; `gandiva/integrations/tshark_runner.py`; traffic models | `tests/test_detection_matrix_v2.py`; traffic D2 tests; report/UI tests | v2.0 audit and v2.1 stable | Verified |
| 3.5 Evaluation | The current automated record is 339 tests and 214 parameterised subtests passing. | Current test suite under `tests/` | `python -m pytest -v`, executed for the working tree | Current working tree, 11 Aug 2026 | Verified execution record; not accuracy evidence |
| 3.5 Evaluation | Precision, recall, F1, TP, FP and FN require researcher-supplied ground truth. | No empirical result dataset exists in repository | Not applicable | Not applicable | Researcher input required |
| 4.1 Requirements | Direct Python dependencies are Flask and cryptography with bounded version ranges. | `requirements.txt` | import, UI, TLS and packaging tests | Current working tree | Verified |
| 4.2 Architecture | The package separates core, integrations, models, detections, intelligence, correlation, reporting and Web presentation. | `gandiva/` directory structure | Tests mirror these component boundaries | v2.1 stable plus working-tree packaging/UI modules | Verified |
| 4.3 Orchestration | Nmap precedes service-gated network checks, HTTP/fingerprinting, TLS, intelligence, optional traffic, correlation and reporting. | `gandiva/core/scanner.py`; `gandiva/web/scan_manager.py` | scanner integration, traffic, intelligence and progress tests | Stable scanner plus working-tree progress callbacks | Verified |
| 4.3 Failure isolation | Intelligence and correlation failures are non-fatal to collected scan evidence. | `gandiva/core/scanner.py`; `gandiva/intelligence/engine.py` | `tests/test_v21_scanner_integration.py`; provider tests | v2.1 stable | Verified |
| 4.4 Matrix counts | Matrix 2.1 contains Network 21, Web 37, TLS 16, Traffic 26, Correlation 20: total 120. | `gandiva/__init__.py`; `docs/detection-matrix-v2.1.md` | `tests/test_detection_matrix_v2.py`; `tests/test_v21_semantics.py` | `gandiva-detection-matrix-v2.1-stable` | Verified |
| 4.4 Matrix identity | Documented and implemented rule-ID sets are identical with no duplicates. | matrix documentation; detectors; correlation rules | matrix reconciliation tests | v2.1 stable | Verified |
| 4.5 Finding semantics | Findings carry class, validation state, target scope, Internet exposure, exploitability and priority. | `gandiva/models/finding.py`; `gandiva/detections/policy.py` | `tests/test_v21_semantics.py` | v2.1 stable | Verified |
| 4.5 Scope semantics | Private SSH/SMTP reachability is not automatically represented as a vulnerability or confirmed Internet exposure. | `gandiva/core/scope.py`; detection policy/network rules | `tests/test_v21_semantics.py`; scanner integration tests | v2.1 stable | Verified |
| 4.6 Nmap | Nmap uses an argument list without a shell and falls back when OS detection permissions fail. | `gandiva/integrations/nmap_runner.py` | `tests/test_nmap_runner.py`; parser tests | M1 through v2.1 | Verified |
| 4.6 Safe network checks | Service checks are Nmap-gated, bounded, non-fatal, and avoid state-changing operations. | `gandiva/core/network_checks.py`; protocol integrations | `tests/test_network_safe_checks.py`; safe-detection tests | v2-A and v2.1 stable | Verified |
| 4.7 HTTP | HTTP assessment uses controlled timeouts, redirect policy, safe headers/cookie metadata and bounded probes. | `gandiva/integrations/http_client.py`; `http_probe_planner.py`; HTTP models | HTTP, Web B1/B2 and probe-planner tests | v2-B phases and v2.1 stable | Verified |
| 4.7 False-positive controls | Generic login, status, JSON and HTTP 200 responses do not alone prove sensitive exposure. | `gandiva/integrations/http_probe_planner.py`; `gandiva/detections/web.py` | Web and probe signature negative-control tests | v2-B2 and v2.1 stable | Verified |
| 4.8 TLS | TLS evidence represents certificate/trust/identity and supported properties; unreliable properties remain unknown. | `gandiva/integrations/tls_client.py`; `gandiva/models/tls.py`; TLS detector | TLS client, hostname, metadata and v2 tests | v2-C and v2.1 stable | Verified |
| 4.9 Traffic | Offline PCAP and live capture use the same TShark analysis path. | `gandiva/core/traffic.py`; `gandiva/integrations/tshark_runner.py`; scanner capture wrapper | traffic, parser, runner and scanner tests | M5 plus working-tree live-capture refinements | Verified |
| 4.9 Capture safety | Live capture is bounded, starts before Nmap when requested, and cleanup runs in `finally`; unavailable capture does not fail active scanning. | `gandiva/core/scanner.py`; `tshark_runner.py` | `tests/test_traffic_detection.py`; `tests/test_traffic_status_progress.py` | Current working tree | Verified |
| 4.9 Canonical status | Traffic presentation uses explicit canonical states and never relies on blank counters. | `gandiva/models/traffic_status.py`; report and UI consumers | `tests/test_traffic_status_progress.py`; HTML/Markdown tests | Current working tree | Verified |
| 4.10 Fingerprinting | Web server, framework, CMS and platform fingerprints carry product/version/confidence/evidence-source metadata. | `gandiva/detections/web.py`; intelligence models/matcher | `tests/test_web_technology_intelligence.py` | v2-F and v2.1 stable | Verified |
| 4.11 Inventory | Product/version/CPE inventory is deduplicated by endpoint and technology identity before provider use. | `gandiva/intelligence/inventory.py`; engine | vulnerability-intelligence tests | v2.1 stable | Verified |
| 4.11 NVD | NVD lookup is optional, CPE-oriented, timeout/size bounded, cached and non-fatal. | `gandiva/intelligence/nvd.py` | mocked NVD failure, rate-limit, applicability and cache tests | v2.1 stable | Verified |
| 4.11 Version uncertainty | Distribution/backport ambiguity is represented as probable rather than exact. | intelligence matching/NVD parsing modules | `tests/test_vulnerability_intelligence_v21.py` | v2.1 stable | Verified |
| 4.11 SearchSploit | SearchSploit enrichment performs metadata-only bounded CVE JSON lookup and does not execute exploits. | `gandiva/intelligence/searchsploit.py` | `tests/test_searchsploit_integration.py`; intelligence tests | Stable provider plus working-tree health audit | Verified |
| 4.11 CISA KEV/EPSS | CISA KEV is optional/non-fatal; EPSS fields exist but its live provider is disabled. | `gandiva/intelligence/kev.py`; engine/models | KEV and status tests | v2.1 stable | Verified |
| 4.11 Record separation | Dynamic CVEs are stored in `vulnerabilities` and are not additional matrix rules; CVSS severity is separate from priority/exploit metadata. | intelligence models/engine; scanner summary | intelligence, reporting and semantic tests | v2.1 stable | Verified |
| 4.12 Correlation | Twenty rules align target/port/protocol/service evidence, preserve raw findings and deduplicate correlation output. | `gandiva/correlation/engine.py`; `rules.py` | correlation engine/rule/v2 tests | v2.0 and v2.1 stable | Verified |
| 4.13 Reporting | JSON plus HTML, Markdown and CSV outputs are implemented; format failure is isolated. | scanner JSON; `gandiva/reporting/` | report builder and renderer tests | M7 plus v2.1/working-tree refinements | Verified |
| 4.13 Report safety | HTML escapes evidence, paths are contained, and report inputs are redacted. | HTML renderer; report builder; redaction utility | HTML injection, traversal and planted-secret tests | audit/v2.1/current tree | Verified |
| 4.14 Web UI | Dashboard, new scan, progress, result tabs, history, save/delete and report regeneration are implemented. | `gandiva/web/`; templates/static assets | `tests/test_web_ui.py`; storage/progress tests | Current working tree; Web UI metadata 1.1 | Verified |
| 4.14 Retention | Temporary redacted scans expire after 24 hours from explicit UTC metadata; saved scans do not expire. | `gandiva/web/storage.py` | `tests/test_web_storage.py` | Current working tree | Verified |
| 4.14 Progress | A process-local serialized worker advances progress from actual scanner stage callbacks; optional stages are omitted. | `gandiva/web/jobs.py`; manager; routes; scanner callbacks | `tests/test_traffic_status_progress.py` | Current working tree | Verified |
| 4.15 Packaging | Installer uses `/opt/gandiva/app`, a private `/opt/gandiva/runtime`, `/etc/gandiva`, `/var/lib/gandiva`, a dedicated account and systemd. | `install.sh`; `packaging/`; Linux docs | `tests/test_linux_packaging.py`; install-config tests | Current working tree | Verified by source/tests; real reinstall remains operator acceptance |
| 4.15 CLI | Launcher exposes scan, web, info, status, providers, config, doctor, self-test, benchmark, service, backup/restore and safe update commands. | `gandiva/launcher.py`; `management.py`; `doctor.py` | management and packaging tests | Current working tree | Verified |
| 4.16 Service hardening | systemd applies dedicated user/group, NoNewPrivileges, PrivateTmp, ProtectHome and ProtectSystem=strict with selected writable paths. | `packaging/gandiva.service` | packaging template tests | Current working tree | Verified configuration; deployment acceptance required |
| 5.2 Milestones | Matrix v1.5 contains 47 rules; v2.0 expands to 120; v2.1 retunes semantics without changing IDs. | matrix documents; Git history | v1.5/v2/v2.1 matrix tests | `f49e217`, `cf7b573`, `23f26fe` | Verified |
| 6.3 Functional evaluation | Passing tests establish regression/functional behaviour, not real-world vulnerability-detection accuracy. | Tests and execution output | 339 tests, 214 subtests | Current working tree | Verified distinction |
| 6.4–6.6 Empirical results | No authorised ground-truth accuracy, performance, CPU/RAM or comparative dataset is stored. | Repository-wide audit | No such test artefact | Not applicable | Researcher input required |
| 6.7 Reliability | Provider failures, malformed optional evidence and capture failures are tested as non-fatal where designed. | scanner/providers/report/UI modules | provider, reporting, scanner and progress failure tests | v2.1/current tree | Verified functional resilience; repeated-scan statistics absent |
| 7 Ethics | Project P195466 was approved as Low Risk on 29 June 2026, supervised by Seyran Naghdi; no human participants, personal data or external organisations were involved. | `ethics/Certificate-195466.pdf`; `ethics/Checklist-195466.pdf`; `ethics/Comments-195466.pdf` | Not applicable | Authoritative ethics records | Verified |
| 7 Data management | Research data is restricted to the researcher and supervisor on University-approved storage/password-protected devices, with secure deletion planned for 30 September 2026. | `ethics/Checklist-195466.pdf`, pp. 8–9 | Not applicable | Authoritative ethics record | Verified |

## Academic evidence used and further evidence required

The revised dissertation cites Hevner et al. (2004) and Peffers et al. (2007)
for design science; Scarfone et al. (2008) for security testing; Manadhata and
Wing (2011) for attack-surface reasoning; OWASP WSTG 4.2 for web testing; NIST
SP 800-52 Rev. 2 for TLS; Lyon (2009) for Nmap; Sanders (2017) and the Wireshark
User’s Guide for packet analysis; FIRST, NIST NVD and CISA KEV for vulnerability
intelligence; and primary UK legislation/ICO guidance for legal and privacy
analysis. The DOCX contains the full APA 7 reference list used in the text.

Further peer-reviewed evidence would strengthen claims concerning analyst
workload, evidence correlation, vulnerability-management prioritisation and
comparative platform usability. Official product documentation should be used
for Nessus, Greenbone/OpenVAS and OWASP ZAP feature comparisons; without a
controlled side-by-side experiment, these must remain architectural rather
than performance comparisons.

Do not generate or infer DOI values. Every reference should be checked against
the original publication and formatted in APA 7 by the researcher.
