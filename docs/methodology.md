# Methodology

aixwalk puts the threat taxonomy from two papers into a machine-readable form and connects it
to the public frameworks that practitioners report against.

## Sources

- **P1:** R. Handa, "Adversarial Simulation and Resilience Engineering for Enterprise AI
  Systems," IJCESEN 11(4):9288–9294, 2025. doi:10.22399/ijcesen.4413
- **P2:** R. Handa, "Securing the Intelligent Software Supply Chain: Vulnerability Detection and
  Exploit Pathways in AI-Integrated Systems," Journal of Computational Analysis and Applications
  34(12):46–56, 2025. doi:10.48047/jocaaa.2025.34.12.06

## How the papers map to the dataset

| Dataset field | Source | Notes |
|---|---|---|
| `adversarial_category` | P1 §2 and Table 1 (*AI System Lifecycle Attack Categories*) | The four attack categories in P1: model evasion, data poisoning, prompt manipulation and multi-vector attack. Categories outside this split (privacy inference, supply chain, agent identity, and so on) are `null`. |
| `lifecycle` | P1 §2 ("vulnerabilities can emerge at any stage, from initial data collection through model deployment and ongoing inference"); P2 "Upstream and Downstream Threats" | Extended with `artifact`, `supply_chain` and `agent`. |
| `layers` | P1 §3 and Table 2 (*Machine Learning System Infrastructure Components*: model, ingestion, processing, validation, observability and deployment layers) | P1's "deployment layer" (serving layers) is called `serving`. `orchestration` was added for agent runtimes. |
| `persistence`, `detection_difficulty` | P1 Table 1 columns of the same names | Assigned per category as editorial judgments. |
| AIX-08 to AIX-11, AIX-16 | P2 "Multi-Layered Attack Surfaces" (poisoning taxonomy), "Upstream and Downstream Threats" (trojaning, compromised repositories, pre-trained model risk), "Comprehensive Component Analysis" (provenance) | Implemented by the companion scanner modelbom. |
| AIX-05, AIX-06 | P1 §1 and P2 Introduction (membership inference, model inversion, memorization) | |
| AIX-20 | P1 §2 ("multi-vector attacks … uncover systemic weaknesses that arise from the interaction between components") and Table 1 (multi-vector: all phases, cascading system failures) | Lines up with OWASP ASI08 Cascading Failures. |
| `nist_ai_rmf` mappings | P1 §4–5 (resilience maturity, governance, audit trails, risk acceptance) | Each listed subcategory is one that testing or controlling the threat produces evidence for. |

## Framework versions

| Key | Framework | Version bundled | Source |
|---|---|---|---|
| `owasp_llm` | OWASP Top 10 for LLM Applications | 2025 | genai.owasp.org |
| `owasp_agentic` | OWASP Top 10 for Agentic Applications | 2026 (published December 2025) | genai.owasp.org |
| `mitre_atlas` | MITRE ATLAS | data release 2026.11 | github.com/mitre-atlas/atlas-data |
| `nist_ai_rmf` | NIST AI RMF (AI 100-1) | 1.0 | AI RMF Playbook |
| `iso_42001` | ISO/IEC 42001 Annex A | 2023, control groups only | iso.org |

When a framework publishes a new version, the reference file is updated first, the test suite
flags every mapping that no longer resolves, and those mappings are then reviewed.
