# LLM-Augmented SOC

A three-host security operations lab for studying alert triage with a local language model. Wazuh supplies the detection evidence. Shuffle routes alerts to a FastAPI service, which applies scenario-specific checks and requests structured analysis from Ollama. Analysts can compare the resulting decisions with indexed evidence. Active response is disabled in the reference Compose configuration.

## Architecture

```mermaid
flowchart LR
    V[Victim agent] --> W[Wazuh Manager]
    S[Suricata] --> W
    W --> I[Indexer]
    W --> Q[Shuffle]
    Q --> A[AI SOC Engine]
    A <--> L[Windows Ollama]
    Q -. reviewed cases .-> T[TheHive]
    Q --> C[Collector]
    I --> C
    C --> D[Dashboard indices]
```

| Area | Repository paths | Purpose |
| --- | --- | --- |
| Detection | `wazuh-config/`, `sigma-rules/`, `victim/` | Agent, audit and manager templates, detection rules and lab services |
| Triage | `ai-engine/`, `tests/` | Python 3.11 API, knowledge base, prompts, schemas, model checks and contract tests |
| Orchestration | `shuffle-workflows/`, `shuffle-apps/`, `thehive-config/` | Five workflow templates, TheHive integration and case templates |
| Reporting | `collector-live/`, `collector-support/`, `dashboard_collector/`, `dashboards/` | Live projection, imported helper modules, provisioning, saved objects and KPI dashboards |
| Infrastructure | `docker-compose.yml`, `docker/` | Integrated stack and component examples |

## Rebuild in an isolated lab

This source snapshot requires site-specific provisioning. The documentation network 192.0.2.0/24 represents the inference host (.1), SOC (.10), victim (.20) and test source (.30). Replace these references and the placeholder account lab consistently across Python, PowerShell, systemd and service configuration. Keep LF endings for pinned files.

1. On a fresh Linux SOC host, install Docker Engine with Compose and Python 3.11. Clone the private repository, then prepare private configuration.

   ```sh
   umask 077
   cp .env.example .env
   mkdir -p runtime/tmp wazuh-config/certs /home/lab/runtime/kb2/{catalog,results} /home/lab/secrets
   ```

2. Populate the required variables in .env with new lab credentials. Configure matching service accounts, generate the Wazuh certificates and supply wazuh-config/certs/root-ca.pem. Provision shuffle_encryption.env and kb1_ssh_binding.key under /home/lab/secrets with restricted permissions. Replace REPLACE_ME values locally. Review image tags, network interfaces and exposed ports before starting services. Keep the stack isolated from public networks.
3. Provision the approved Ollama model soc-qwen35:4b-q4km on the inference host. Verify its digest against ai-engine/windows_ollama.py. Align the endpoint with OLLAMA_HOST. Model weights are external. Validate the integrated stack with `docker compose config --quiet`, then use `docker compose up -d --build` on the new host. Check `docker compose ps` and inspect the API on port 8888.
4. Enroll a fresh Wazuh agent on the victim. Merge the supplied ossec.conf and audit rules with the new installation. Place the victim service directories under /home/lab and adapt the web service unit. Import the Shuffle templates disabled, recreate authentication bindings and webhook URLs, then connect the manager integration. Review each action before enabling a workflow. Leave containment disabled.
5. Install collector-live and collector-support under /home/lab. Use the example JSON files as field inventories. Configure least-privilege access using dashboard_collector/config.example.json, provision the mappings and import dashboards.ndjson into the intended tenant. Generate new baseline-windows.json, protected.json, demo_alert_ids.json, checkpoints and runtime-config.json for the new environment. Review baseline_gate.py against approved source hashes after changing addresses. Keep writes disabled until validation succeeds. The service candidate is a starting point.
6. Confirm agent connectivity, index access and model identity before accepting events. The exported workflows are filesystem templates. Live Shuffle database state and execution history are excluded. No clean-host deployment was performed for this snapshot.

## Experimental scenarios

* **SSH** — ssh_runtime.py correlates authentication events with bounded evidence. Recreate the binding key and trusted source mapping locally.
* **Web** — webrouter and victim/kb2-victim implement the replay workflow. The Windows menu and session helper require a separately provisioned SSH identity. Supply the approved eight-row catalog under /home/lab/runtime/kb2/catalog and copy webrouter/ids.json to /home/lab/runtime/stage/engine/ids.json. Raw requests, sessions and results are excluded.
* **FIM** — kb3_v5 and victim/kb3-victim cover three demo files and the 0640 to 0644 permission change detected by Wazuh rule 550. Recreate the demo inventory in the isolated evidence directory before use.

## Recorded results

The November 2026 Step 4 evaluation measured end-to-end latency under two workloads. These historical measurements predate the December engine snapshot.

| Workload | Valid analyses | Median | p95 |
| --- | ---: | ---: | ---: |
| Normal | 16/16 | 85.47 s | 130.00 s |
| Burst | 6/6 | 231.80 s | 315.50 s |

Prompt token usage fell by 52.59% in that evaluation. Completion counts measure pipeline delivery. They do not establish classification accuracy or authorize automated blocking. No experiments were rerun during export.

## Provenance

Based on [Sandeep Mothukuri's AI-Augmented-SOC-Lab](https://github.com/sandeepmothukuri/AI-Augmented-SOC-Lab), observed at revision `45a2f25`. The original MIT notice is retained in [LICENSE](LICENSE). This independent snapshot combines the deployed engine and collector, Windows orchestration and victim-side lab code. It excludes upstream Git history, private keys, runtime records, raw evidence, model binaries and redundant archives.
