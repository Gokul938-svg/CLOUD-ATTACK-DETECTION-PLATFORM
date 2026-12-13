# ☁️ Cloud Attack Detection Platform

### Cloud Security Monitoring and Suspicious Activity Detection

**Project Status:** 🚧 In Progress

## 📌 1. Project Overview

The **Cloud Attack Detection Platform** is a Python-based cloud security monitoring system designed to collect, process, and analyze AWS CloudTrail logs to identify potentially suspicious activities in an AWS environment.

The platform integrates AWS CloudTrail, Amazon S3, Python-based detection rules, and SQLite to monitor cloud activities and identify suspicious events.

A Streamlit dashboard provides centralized visibility into CloudTrail events, security alerts, user activity, and severity analysis.

## 🎯 2. Project Objectives

- Monitor AWS account activities using AWS CloudTrail.
- Collect and process CloudTrail JSON logs from Amazon S3.
- Detect suspicious activities using Python-based detection rules.
- Generate security alerts with severity levels.
- Analyze user behaviour and API activities.
- Provide centralized cloud security monitoring through a dashboard.
- Support investigation of suspicious AWS activities.

## 🛠️ 3. Technologies Used

| Technology | Purpose |
|---|---|
| Amazon Web Services (AWS) | Cloud platform |
| AWS CloudTrail | Cloud activity monitoring |
| Amazon S3 | CloudTrail log storage |
| Python 3.11 | Application development |
| Boto3 | AWS service integration |
| SQLite | Database storage |
| Streamlit | Dashboard development |
| JSON | CloudTrail event format |
| AWS CLI | AWS management |
| Visual Studio Code | Development environment |

## 🏗️ 4. System Architecture

```text
             AWS Environment
                    |
                    v
             AWS CloudTrail
                    |
                    v
                Amazon S3
                    |
                    v
           Python S3 Ingestion
                    |
                    v
          JSON Event Processing
                    |
                    v
            SQLite Database
                    |
                    v
            Detection Engine
                    |
                    v
             Security Alerts
                    |
                    v
          Streamlit Dashboard
```

## 🔍 5. Main Modules and Development Progress

### 5.1 Detection Engine

**Status: Implemented**

The Detection Engine uses Python-based rules to analyze AWS CloudTrail events and identify potentially suspicious activities.

Implemented detection features:

- [x] Failed Login Detection
- [x] Repeated Failed Login Detection
- [x] Brute Force Attack Detection
- [x] IAM Privilege Change Detection
- [x] Access Key Creation Detection
- [x] Suspicious API Activity Detection
- [x] S3 Bucket Policy Change Detection
- [x] CloudTrail Tampering Detection
- [x] Security Group Exposure Detection
- [x] Unusual IP / Region Detection

Detection rules are implemented and are undergoing testing and refinement.

### 5.2 Alert Management

**Status: Planned – Next Development Phase**

Planned features:

- [ ] Alert Investigation Workflow
- [ ] Alert Status Management
- [ ] Assign Alerts for Investigation
- [ ] Investigation Notes
- [ ] Alert Filtering and Prioritization
- [ ] Alert History

### 5.3 Behaviour Analysis

**Status: Basic Analysis Implemented**

The dashboard provides activity-based analysis of CloudTrail events.

Current and planned features:

- [x] Identity-wise Event Analysis
- [x] User Activity Statistics
- [x] Behaviour Analysis Dashboard
- [ ] Advanced User Behaviour Baselines
- [ ] New IP Detection and Behaviour Comparison
- [ ] Normal vs Suspicious Behaviour Analysis

### 5.4 Severity Analysis

**Status: Implemented**

Security alerts are classified according to severity levels.

- [x] Critical Severity Classification
- [x] High Severity Classification
- [x] Medium Severity Classification
- [x] Low Severity Classification
- [x] Rule-based Severity Assignment
- [x] Severity-wise Alert Analysis

### 5.5 Streamlit Dashboard

**Status: Implemented**

The Streamlit dashboard provides a centralized interface for monitoring AWS CloudTrail events and security alerts.

Implemented dashboard pages:

- [x] Overview
- [x] All CloudTrail Events
- [x] Security Alerts
- [x] Behaviour Analysis
- [x] Severity Analysis
- [x] Event Investigation
- [x] Ingestion Monitoring
- [x] Data Refresh and Log Collection Controls
- [x] Search and Filtering

### 5.6 Automatic CloudTrail Collection

**Status: S3 Ingestion Implemented – Scheduling Planned**

Current implementation:

- [x] AWS S3 Connection
- [x] CloudTrail Region Discovery
- [x] Recent CloudTrail Log Collection
- [x] Gzip JSON Log Processing
- [x] Event Normalization
- [x] SQLite Database Storage
- [x] Processed Object Tracking
- [x] ETag-based Duplicate Processing Prevention
- [ ] Continuous Scheduled Collection
- [ ] Automated Background Monitoring

### 5.7 Live Testing with Employee1

**Status: Planned**

Planned testing activities:

- [ ] Successful Login Testing
- [ ] Failed Login Testing
- [ ] Repeated Login Testing
- [ ] Brute Force Detection Testing
- [ ] IAM Privilege Change Testing
- [ ] Suspicious API Testing
- [ ] Alert Generation Verification
- [ ] Severity Verification
- [ ] Dashboard Verification
- [ ] False Positive Testing

### 5.8 Final Project Preparation

**Status: In Progress**

- [ ] Complete System Testing
- [ ] Database Validation
- [ ] AWS Permission and Security Review
- [ ] Error Handling Verification
- [ ] Bug Fixing
- [ ] System Architecture Diagram
- [ ] Data Flow Diagram
- [ ] Project Screenshots
- [ ] Project Documentation
- [ ] Final Project Report
- [ ] Presentation Slides
- [ ] Viva Questions and Answers
- [ ] Final Demonstration Preparation

## 📸 6. Dashboard Screenshots

The following screenshots will demonstrate the dashboard interface and its monitoring capabilities.

### 6.1 Overview Dashboard

![Overview Dashboard](screenshots/overview.png)

### 6.2 Security Alerts

![Security Alerts](screenshots/security-alerts.png)

### 6.3 Behaviour Analysis

![Behaviour Analysis](screenshots/behaviour-analysis.png)

### 6.4 Severity Analysis

![Severity Analysis](screenshots/severity-analysis.png)

### 6.5 Event Investigation

![Event Investigation](screenshots/event-investigation.png)

## 📂 7. Project Structure

```text
CloudAttackDetectionPlatform/
│
├── main.py
├── dashboard.py
├── database.py
├── detection_engine.py
├── s3_ingestion.py
├── test_detection_rules.py
├── inspect_logins.py
├── sample_event.json
├── requirements.txt
├── .gitignore
├── README.md
│
└── screenshots/
    ├── overview.png
    ├── security-alerts.png
    ├── behaviour-analysis.png
    ├── severity-analysis.png
    └── event-investigation.png
```

## ⚙️ 8. Installation and Setup

### Step 1: Clone the Repository

```bash
git clone https://github.com/Gokul938-svg/CLOUD-ATTACK-DETECTION-PLATFORM.git
```

### Step 2: Navigate to the Project Folder

```bash
cd CLOUD-ATTACK-DETECTION-PLATFORM
```

### Step 3: Create a Virtual Environment

```bash
python -m venv venv
```

### Step 4: Activate the Virtual Environment

For Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### Step 5: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 6: Configure AWS CLI

Configure an AWS CLI profile with the required permissions for CloudTrail and S3 access.

```bash
aws configure --profile security-analyst
```

Never upload AWS access keys or secret keys to GitHub.

### Step 7: Run the Application

Run the main application:

```bash
python main.py
```

Launch the Streamlit dashboard:

```bash
python -m streamlit run dashboard.py
```

## 🔐 9. Security Considerations

- Keep AWS credentials and secret keys private.
- Follow the principle of least privilege when configuring IAM permissions.
- Never upload AWS credentials to GitHub.
- Do not upload local database files or raw CloudTrail logs.
- Protect sensitive account information and user activity.
- Perform security testing in a controlled AWS environment.

## 🚀 10. Future Enhancements

- Alert investigation and status management.
- Advanced user behaviour analysis.
- Continuous scheduled CloudTrail collection.
- Automated security monitoring.
- Improved detection accuracy.
- False-positive reduction.
- Enhanced security analytics and reporting.

## 🎓 11. Project Information

**Project Title:** Cloud Attack Detection Platform

**Subtitle:** Cloud Security Monitoring and Suspicious Activity Detection

**Project Type:** College Final Year Project

**Cloud Platform:** Amazon Web Services (AWS)

**Programming Language:** Python

---

*This project is being developed for educational purposes to understand cloud security monitoring, AWS CloudTrail event analysis, and suspicious activity detection.*