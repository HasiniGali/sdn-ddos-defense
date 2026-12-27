# Intelligent DDoS Detection and Mitigation for SDN (Group 9)

Mininet + Open vSwitch + os-ken (maintained Ryu fork) + scikit-learn / XGBoost.
The controller computes per-source features from OpenFlow flow counters every 2 s,
scores them with several detectors, blocks attackers with drop rules on their ingress
switch, unblocks them when they go quiet, and logs a SHAP explanation for every block.

Team:  Gali Hasini (25BCE2096), Ayush Biswas (25BCE0507), Ustat Kaur (25BAI0022).

## Layout

```
sdnddos/            controller app, features, detectors, mitigation, topology, orchestrator
  controller_app.py   os-ken OpenFlow 1.3 app (switching, polling, detection, mitigation)
  run_controller.py   launcher (os-ken 4.x has no osken-manager)
  flowstats.py        cumulative counters -> per-interval deltas (handles flow expiry)
  features.py         per-source feature vectors
  detectors.py        detector registry (threshold, dt, lr, svm, rf, xgb, ae)
  mitigation.py       block/unblock state machine
  explain.py          per-decision SHAP attributions
  topo.py, traffic.py, benign_client.py, orchestrator.py   experiment harness
experiments/        plan.py (run specs per phase), run_phase.py (runner)
analysis/           dataset building, training, evaluation, CICDDoS2019, plots
scripts/            in_container.sh, analysis.sh, run_phase.sh
results/runs/       one directory per run (spec, manifest, all raw logs)
results/datasets/   per-phase feature tables (parquet)
results/tables/     every number used in the report (CSV)
results/figures/    every figure used in the report
models/             trained detector bundle + training report
report/             report source and the built .docx / .pdf
legacy/             the original prototype, untouched (see REVIEW.md)
```

## Requirements

- Linux host with Docker and the `openvswitch` kernel module (`sudo modprobe openvswitch`).
  Tested on CachyOS kernel 7.3; any Ubuntu 22.04/24.04 host works the same way.
- ~4 GB disk for the image, ~4 GB more if you re-download CICDDoS2019.

Everything else (Mininet 2.3, OVS, os-ken, hping3, iperf3, Python packages) is inside
the image, pinned in `requirements.lock`.

## Reproduce

```bash
# 1. Build the image (~15 min) and check Mininet works
docker build -f docker/Dockerfile -t sdnddos:dev .
scripts/in_container.sh mn --test pingall

# 2. Unit tests
scripts/analysis.sh -m pytest -q tests

# 3. Phase A: training runs (72 runs), dataset, training
python3 experiments/plan.py A
scripts/run_phase.sh A 3
scripts/analysis.sh analysis/build_dataset.py A
scripts/analysis.sh analysis/train.py            # writes models/, picks the proposed model

# 4. Evaluation runs (fresh seeds). PROPOSED is printed by train.py
P=$(python3 -c "import json;print(json.load(open('models/train_report.json'))['proposed'])")
python3 experiments/plan.py B --proposed $P && scripts/run_phase.sh B 4
python3 experiments/plan.py C --proposed $P && scripts/run_phase.sh C 4
for p in B C; do scripts/analysis.sh analysis/build_dataset.py $p; done

# 5. Analysis
scripts/analysis.sh analysis/eval_detection.py B C
scripts/analysis.sh analysis/eval_mitigation.py B C
scripts/analysis.sh analysis/explain_offline.py

# 6. CICDDoS2019 (optional: needs the two CSV zips in data/raw/cicddos2019/)
scripts/analysis.sh -I analysis/cic_prepare.py data/raw/cicddos2019 data/cic/cic_sample.parquet
scripts/analysis.sh analysis/cic_experiments.py cic
scripts/analysis.sh analysis/cic_experiments.py xdom   # after phase B

# 7. Figures and report
scripts/analysis.sh analysis/plots.py
scripts/analysis.sh report/build_report.py
```

Interrupted phases resume: `run_phase.sh` skips runs whose manifest says `done`.

## Running one experiment by hand

```bash
python3 experiments/plan.py B --proposed xgb
scripts/in_container.sh python -m sdnddos.orchestrator results/runs/B/B-udp-high-r0-xgb/spec.json
```

## Safety

Attack traffic (hping3) runs only inside Mininet host namespaces in a container with
no network interface (`--network none`), and `sdnddos/traffic.py` refuses any target
outside `10.0.0.0/24`.

See `REVIEW.md` (review of the original code), `CHANGELOG.md` (fixes),
`RUNLOG.md` (decisions, versions, seeds) and `NOTES_FOR_TEAM.md`.



# Intelligent DDoS Detection and Mitigation for SDN

**Group 9**

An intelligent network security system that detects and mitigates Distributed Denial-of-Service (DDoS) attacks in Software-Defined Networks (SDN) using machine learning, automated traffic monitoring, and explainable AI.

**Technologies:** Mininet | Open vSwitch | OpenFlow 1.3 | os-ken | Python | scikit-learn | XGBoost | SHAP | Docker

---

## 1. Project Overview

Distributed Denial-of-Service (DDoS) attacks are a major network security threat that can overwhelm network resources and disrupt legitimate services.

This project implements an intelligent DDoS detection and mitigation framework using Software-Defined Networking (SDN). It monitors network traffic through OpenFlow flow statistics, extracts traffic features, and applies multiple machine learning models to identify potentially malicious traffic.

The SDN controller continuously monitors source-based traffic patterns at two-second intervals. When suspicious activity is detected, the system automatically installs blocking rules on the corresponding ingress switch.

The system also supports automatic unblocking when suspicious traffic becomes inactive.

Additionally, SHAP (SHapley Additive exPlanations) is integrated to explain the factors contributing to each blocking decision, making the detection process more transparent and interpretable.

## 2. Key Features

- **Traffic Monitoring:** Collects OpenFlow flow statistics at regular two-second intervals.
- **Feature Extraction:** Computes per-source network traffic features using flow counter statistics.
- **Machine Learning-Based Detection:** Supports multiple detection techniques, including Decision Tree, Logistic Regression, SVM, Random Forest, and XGBoost.
- **Automated Mitigation:** Dynamically blocks suspicious traffic by installing OpenFlow drop rules on ingress switches.
- **Automatic Unblocking:** Removes blocking rules when malicious traffic becomes inactive.
- **Explainable AI:** Uses SHAP to generate explanations for individual blocking decisions.
- **Experiment Automation:** Supports reproducible experiments with different configurations and random seeds.
- **Dataset Evaluation:** Includes optional evaluation using the CICDDoS2019 dataset.
- **Isolated Testing:** Runs attack traffic inside isolated Mininet host namespaces within a Docker container.

## 3. System Architecture

The project follows this workflow:

```text
             Network Traffic
                    |
                    v
             Mininet Topology
                    |
                    v
              Open vSwitch
                    |
                    v
          OpenFlow Flow Statistics
                    |
                    v
             Feature Extraction
                    |
                    v
          Machine Learning Detection
                    |
             +------+------+
             |             |
             v             v
        Benign Traffic  Malicious Traffic
             |             |
             v             v
        Allow Traffic  SHAP Explanation
                           |
                           v
                    Mitigation Engine
                           |
                           v
                    Install Drop Rule
                           |
                           v
                     Block Attacker
                           |
                           v
                    Automatic Unblocking
```

## 4. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core implementation and experiment automation |
| Mininet | Network topology emulation |
| Open vSwitch | Software-based network switching |
| OpenFlow 1.3 | Communication between controller and switches |
| os-ken | SDN controller framework |
| scikit-learn | Machine learning detection models |
| XGBoost | Gradient-boosted detection model |
| SHAP | Explainability of detection and blocking decisions |
| Docker | Isolated and reproducible execution environment |
| CICDDoS2019 | External dataset for optional evaluation |

## 5. Project Structure

```text
sdnddos/
    controller_app.py
    run_controller.py
    flowstats.py
    features.py
    detectors.py
    mitigation.py
    explain.py
    topo.py
    traffic.py
    benign_client.py
    orchestrator.py

experiments/
    plan.py
    run_phase.py

analysis/
    dataset building
    model training
    evaluation
    CICDDoS2019 processing
    visualization

scripts/
    in_container.sh
    analysis.sh
    run_phase.sh

results/
    runs/
    datasets/
    tables/
    figures/

models/
    trained detector bundle
    training report

report/
    report source
    built DOCX and PDF

legacy/
    original prototype
```

### Important Components

- `controller_app.py` – Implements the os-ken OpenFlow 1.3 controller, switching, polling, detection, and mitigation.
- `run_controller.py` – Launches the controller.
- `flowstats.py` – Converts cumulative flow counters into per-interval deltas and handles flow expiry.
- `features.py` – Extracts per-source traffic feature vectors.
- `detectors.py` – Provides a detector registry for different machine learning models.
- `mitigation.py` – Implements the attacker blocking and unblocking mechanism.
- `explain.py` – Generates SHAP explanations for blocking decisions.
- `topo.py` – Defines the Mininet network topology.
- `traffic.py` – Generates network traffic for experiments.
- `orchestrator.py` – Coordinates experiment execution.

## 6. Requirements

### Host Requirements

- Linux host.
- Docker installed and configured.
- Open vSwitch kernel module.
- Approximately 4 GB of disk space for the Docker image.
- Approximately 4 GB additional space if CICDDoS2019 is downloaded again.

The project was tested on CachyOS kernel 7.3. Ubuntu 22.04 and Ubuntu 24.04 hosts are also supported.

### Dependencies

The Docker image includes:

- Mininet 2.3
- Open vSwitch
- os-ken
- hping3
- iperf3
- Required Python packages

Python dependencies are pinned in `requirements.lock`.

## 7. Installation and Execution

### Step 1: Clone the Repository

```bash
git clone https://github.com/HasiniGali/sdn-ddos-defense.git

cd sdn-ddos-defense
```

### Step 2: Enable Open vSwitch Kernel Module

```bash
sudo modprobe openvswitch
```

### Step 3: Build the Docker Image

```bash
docker build -f docker/Dockerfile -t sdnddos:dev .
```

### Step 4: Test Mininet Connectivity

```bash
scripts/in_container.sh mn --test pingall
```

### Step 5: Run Unit Tests

```bash
scripts/analysis.sh -m pytest -q tests
```

### Step 6: Run Phase A – Training Experiments

```bash
python3 experiments/plan.py A

scripts/run_phase.sh A 3

scripts/analysis.sh analysis/build_dataset.py A

scripts/analysis.sh analysis/train.py
```

This phase generates the training dataset and trains the detection models. The proposed model is selected and recorded in the training report.

### Step 7: Run Evaluation Experiments

Retrieve the proposed model:

```bash
P=$(python3 -c "import json;print(json.load(open('models/train_report.json'))['proposed'])")
```

Run Phase B:

```bash
python3 experiments/plan.py B --proposed $P

scripts/run_phase.sh B 4
```

Run Phase C:

```bash
python3 experiments/plan.py C --proposed $P

scripts/run_phase.sh C 4
```

Build evaluation datasets:

```bash
for p in B C; do
    scripts/analysis.sh analysis/build_dataset.py $p
done
```

### Step 8: Perform Analysis

Evaluate detection performance:

```bash
scripts/analysis.sh analysis/eval_detection.py B C
```

Evaluate mitigation performance:

```bash
scripts/analysis.sh analysis/eval_mitigation.py B C
```

Generate offline explanations:

```bash
scripts/analysis.sh analysis/explain_offline.py
```

### Step 9: Optional CICDDoS2019 Evaluation

This step requires the two CICDDoS2019 CSV archives to be placed in:

`data/raw/cicddos2019/`

Prepare the dataset:

```bash
scripts/analysis.sh -I analysis/cic_prepare.py data/raw/cicddos2019 data/cic/cic_sample.parquet
```

Run CICDDoS2019 experiments:

```bash
scripts/analysis.sh analysis/cic_experiments.py cic
```

Run cross-domain experiments after Phase B:

```bash
scripts/analysis.sh analysis/cic_experiments.py xdom
```

### Step 10: Generate Figures and Report

Generate visualizations:

```bash
scripts/analysis.sh analysis/plots.py
```

Build the project report:

```bash
scripts/analysis.sh report/build_report.py
```

The generated figures, tables, and report are stored in their respective project directories.

## 8. Running a Single Experiment

To execute an individual experiment manually:

```bash
python3 experiments/plan.py B --proposed xgb

scripts/in_container.sh python -m sdnddos.orchestrator results/runs/B/B-udp-high-r0-xgb/spec.json
```

## 9. Experiment Reproducibility

The project supports reproducible experiments using predefined experiment specifications and random seeds.

Each experiment generates its own run directory containing the specification, manifest, and raw logs.

Interrupted experiment phases can be resumed. The `run_phase.sh` script skips runs whose manifests are already marked as `done`.

## 10. Safety and Isolation

Network attack traffic is generated only inside Mininet host namespaces running within an isolated Docker container.

The container uses:

```bash
--network none
```

Additionally, `sdnddos/traffic.py` restricts attack targets to the `10.0.0.0/24` subnet and refuses targets outside this range.

These restrictions help ensure that experimental attack traffic remains isolated from external networks.

## 11. Documentation and Supporting Files

The repository also includes:

- `REVIEW.md` – Review of the original implementation.
- `CHANGELOG.md` – Record of project changes and fixes.
- `RUNLOG.md` – Experiment decisions, software versions, and random seeds.
- `NOTES_FOR_TEAM.md` – Additional project notes.
- `report/` – Project report source and generated documents.

## 12. Team Members

**Group 9**

1. Gali Hasini – 25BCE2096
2. Ayush Biswas – 25BCE0507
3. Ustat Kaur – 25BAI0022

---

**Repository:** https://github.com/HasiniGali/sdn-ddos-defense

**Project Domain:** Network Security | Software-Defined Networking | Machine Learning | Explainable AI
