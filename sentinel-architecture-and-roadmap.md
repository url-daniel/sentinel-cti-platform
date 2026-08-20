# SENTINEL — AI-Powered CTI & Authorized Phishing Simulation Platform
### Technical Architecture, Specifications & Implementation Roadmap

---

## 1. System Architecture & Tech Stack

| Layer | Choice | Rationale |
|---|---|---|
| Backend API | **FastAPI** (Python) | Async-native, auto-generated OpenAPI docs, strong fit for ML/NLP integration, faster to iterate than Django for a capstone timeline |
| Frontend | **React + Vite + TailwindCSS** | Fast dev loop, component reuse across Admin/Analyst/End-user views |
| Primary DB | **PostgreSQL** | Relational integrity for users, campaigns, IoCs, audit trail |
| Search/Log index | **OpenSearch** | Full-text search over ingested threat reports, header dumps, and analysis logs |
| Cache / queue broker | **Redis** | Session cache + Celery broker |
| Task queue | **Celery** (Redis-backed) | Async jobs: feed ingestion, IoC enrichment, bulk email analysis |
| AI/NLP | **Claude API** (triage, explanation) + optional fine-tuned **DistilBERT/RoBERTa** classifier for offline/high-volume scoring | LLM for explainability and zero-shot triage; transformer classifier for cheap, fast bulk scoring once labeled data exists |
| Auth | **JWT** + role claims (Admin / Analyst / End-user) | Stateless, works cleanly with FastAPI dependency injection for RBAC |
| Containerization | **Docker Compose** (dev), optional K8s manifests (stretch) | Reproducible environment for demo/defense |

**Why not Kafka for a capstone:** Kafka adds real operational overhead (ZooKeeper/KRaft, partition management) that isn't justified at capstone scale. Celery + Redis gives the same async decoupling with a fraction of the setup cost. Kafka is noted as a stretch goal if the project scales toward a multi-tenant SaaS.

---

## 2. Threat Intelligence & Ingestion Engine

- **Feed sources:** AlienVault OTX (pulse feeds), abuse.ch (URLhaus, ThreatFox), CISA KEV, NVD/CVE feed.
- **STIX/TAXII:** consume STIX 2.1 bundles via a TAXII 2.1 client (`taxii2-client` lib) on a scheduled Celery beat task (every 4–6 hrs).
- **IoC correlation engine:** for every submitted or ingested domain/URL, a Celery task enriches it with:
  - Domain age (WHOIS lookup)
  - SSL certificate issuer + age (crt.sh / direct TLS handshake)
  - MX record presence (DNS query)
  - Reputation score (VirusTotal + URLScan.io API aggregation)
- Enriched IoCs are deduplicated against existing records (by domain/IP hash) and written to Postgres + indexed in OpenSearch.

---

## 3. AI/NLP Phishing Detection & Analysis Pipeline

**Pipeline stages (per submitted item):**
1. **Preprocessing** — strip HTML, extract headers, extract URLs, tokenize body.
2. **Header authentication check** — parse `Authentication-Results` for SPF/DKIM/DMARC alignment; flag `Reply-To` vs `From` domain mismatch.
3. **Lexical URL analysis** — IP-literal hosts, punycode, hyphen density, suspicious TLDs, brand-keyword-outside-domain checks, subdomain depth.
4. **NLP classification** — two-tier:
   - **Tier 1 (fast/cheap):** fine-tuned RoBERTa binary/multi-class classifier trained on a labeled phishing corpus (e.g. Nazario + Enron-derived legitimate mail + public phishing datasets) for high-volume triage.
   - **Tier 2 (explainable):** LLM (Claude) zero-shot pass that returns a structured verdict **and** a plain-language rationale plus named social-engineering tactics (urgency, authority, scarcity, fear).
5. **Score fusion** — weighted combination of heuristic score + Tier 1 confidence + Tier 2 verdict into one final severity (high/med/low) and confidence percentage.
6. **Persistence** — result written to `analyses` table, referenced IoCs upserted into the correlation engine.

This two-tier design directly answers the literature gap identified in the related capstone research: single-model systems are either accurate-but-opaque (classical ML) or explainable-but-unscoped (LLM-only). Fusing both closes that gap.

---

## 4. Safe Simulation & Awareness Module

**Non-negotiable safeguards (see Section 5):**
- Campaign builder only unlocks **after** the target domain is verified as organization-owned (DNS TXT record challenge, same pattern as domain verification in Google Search Console).
- Landing pages never render a real credential form. A "click" redirects to a **safe token URL** (`/sim/{campaign_id}/{target_token}`) that immediately shows a training interstitial — no input fields are ever rendered, so there is nothing to harvest even if someone tried.
- All simulated sends route through a sandboxed SMTP relay restricted to pre-approved internal domains only (enforced at the mail-relay config level, not just app logic).

**Functional flow:**
1. Admin/Analyst builds a campaign: name, lure template, target list (pulled from directory service or CSV).
2. On launch, each target gets a unique tracking token; "sending" is simulated/logged (or routed through the sandboxed relay in a real deployment).
3. Click on the tracking link → timestamped, target flagged, **micro-learning module auto-assigned** based on the specific lure tactic used (e.g., MFA-urgency lure → "MFA Prompt-Bombing Awareness" module).
4. If the target instead uses the "Report Phishing" button (real or simulated), it's logged as a positive signal and excluded from remediation.

**Metrics tracked per campaign and per department:**
- Click-through rate (CTR)
- Reporting rate
- Time-to-report (median time between simulated delivery and report action)
- Department Vulnerability Index — normalized CTR per department, trended across campaigns

---

## 5. Security, Ethics & Safeguards

- **No real credential capture, ever** — enforced architecturally (no password/input fields exist in the simulation landing template), not just by policy.
- **Explicit authorization required** — a campaign cannot launch without an uploaded authorization record (signed by whoever owns the target domain/organization) attached to the campaign object; this is a required foreign key, not an optional checkbox.
- **Domain ownership verification** — DNS TXT challenge before any external-facing simulation domain can be used.
- **Sandbox isolation** — simulation sending environment is network-isolated from the production ingestion/detection pipeline; a compromised simulation component cannot pivot into the real threat-intel store.
- **Audit trail** — every campaign launch, IoC edit, and role change is logged with actor, timestamp, and IP for accountability.
- **Data minimization** — target lists store only what's needed to run the exercise (email, department); no message content beyond the lure template itself is retained after a campaign closes.

---

## 6. Database Schema Overview (ERD outline)

```
users                    campaigns                 campaign_targets
--------------------     --------------------       --------------------
id (PK)                  id (PK)                    id (PK)
name                     name                        campaign_id (FK -> campaigns)
email                    template_id (FK)            email
password_hash            authorization_ref           department
role (admin/analyst/     launched_at                 token (unique)
      enduser)           status                      clicked (bool)
created_at                                            clicked_at
                                                       reported (bool)
                                                       reported_at
                                                       training_module_id (FK, nullable)

templates                 iocs                        analyses
--------------------      --------------------        --------------------
id (PK)                   id (PK)                      id (PK)
name                      domain                       submitted_by (FK -> users)
lure_tactic                ip                           subject
body_html                 ssl_info                     raw_content_hash
subject_line               mx_record                    verdict
                           reputation_score              severity
                           severity                      confidence
                           source (manual/feed/          indicators (JSON)
                                   analysis-derived)      social_engineering_tactics (JSON)
                           first_seen                   spf_result / dkim_result / dmarc_result
                           last_seen                    url_lexical_score
                                                          created_at

training_modules          audit_log
--------------------      --------------------
id (PK)                   id (PK)
title                     actor_id (FK -> users)
duration_minutes          action
linked_tactic             target_type / target_id
content_url                timestamp
                           ip_address
```

Relationships: `campaigns 1—N campaign_targets`, `campaign_targets N—1 training_modules`, `analyses N—1 users`, `analyses N—N iocs` (via a join table `analysis_iocs` if an analysis surfaces multiple indicators).

---

## 7. API Endpoint Specification (representative)

```
POST   /api/auth/login                        -> issues JWT with role claim
GET    /api/auth/me                            -> current user + role

GET    /api/iocs                               -> list IoCs (filter: severity, source)
POST   /api/iocs                                -> add manual IoC        [analyst, admin]
DELETE /api/iocs/{id}                          -> remove IoC              [admin]

POST   /api/analyze                             -> submit email/URL for analysis
GET    /api/analyses                            -> list past analyses (paginated)
GET    /api/analyses/{id}                       -> full analysis detail

GET    /api/templates                           -> list lure templates
POST   /api/campaigns                           -> create campaign        [analyst, admin]
POST   /api/campaigns/{id}/launch               -> launch (requires authorization_ref) [admin]
GET    /api/campaigns/{id}/metrics               -> CTR, report rate, time-to-report
GET    /sim/{campaign_id}/{token}                -> safe landing page, logs click, no data captured
POST   /api/campaigns/{id}/targets/{tid}/report  -> log a "reported" event

GET    /api/reports/department-index            -> department vulnerability index
GET    /api/reports/trend                        -> CTR/report-rate trend over time

GET    /api/users                                -> list users             [admin]
POST   /api/users                                -> invite user            [admin]
PATCH  /api/users/{id}/role                       -> change role            [admin]
```

All mutating endpoints write to `audit_log`. RBAC enforced via a FastAPI dependency that checks the JWT role claim against a per-route allow-list.

---

## 8. Week-by-Week Implementation Timeline (16 weeks / ~4 months)

| Week | Focus |
|---|---|
| 1–2 | Requirements finalization, ERD, API contract draft, repo/CI scaffolding, Docker Compose skeleton |
| 3–4 | Auth + RBAC (FastAPI + JWT), Postgres models/migrations, base React shell with role-aware routing |
| 5–6 | IoC ingestion engine: OTX/abuse.ch feed pull, WHOIS/SSL/MX enrichment, IoC dashboard UI |
| 7–8 | Header/URL heuristic engine (SPF/DKIM/DMARC parsing, lexical URL scoring) + unit tests |
| 9–10 | LLM triage integration (Claude API), score-fusion logic, Analyzer UI, analysis history |
| 11 | (Stretch) Fine-tune/evaluate a RoBERTa classifier on a public phishing dataset for Tier-1 scoring |
| 12–13 | Campaign builder, safe token landing flow, click/report simulation logging, micro-learning auto-assignment |
| 14 | Reports & metrics: CTR/report-rate/department index dashboards |
| 15 | End-to-end testing, security review against the Section 5 safeguards checklist, bug fixing |
| 16 | Documentation, demo dataset seeding, defense rehearsal, final report writeup |

Milestones for supervisor check-ins: end of Week 4 (auth + shell working), Week 8 (ingestion + heuristics working), Week 10 (AI analyzer end-to-end), Week 13 (simulation module functional), Week 16 (final defense-ready build).

---

## 9. Relationship to the Working Prototype

A functional interactive prototype implementing the Analyzer, Threat Intel table, Campaign builder/simulator, Reports dashboard, and RBAC-aware navigation described above has been built as a client-side demo (`sentinel-cti-platform.html`). It uses the real Claude API for AI triage and local JS for the heuristic engine, with browser-persisted storage standing in for PostgreSQL/OpenSearch. It is intended as a UI/UX and interaction-logic proof of concept to demo alongside this architecture document — the FastAPI/Postgres/Celery backend described above is the next real implementation step.
