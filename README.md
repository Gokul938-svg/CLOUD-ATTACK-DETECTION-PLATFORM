# ☁️ Cloud Attack Detection Platform

### Cloud Security Monitoring and Suspicious Activity Detection

**Project Status:** 🚧 Under Development

## 📌 1. Project Overview

The **Cloud Attack Detection Platform** is a Python-based cloud security monitoring system designed to collect, process, and analyze AWS CloudTrail logs to identify potentially suspicious activities in an AWS environment.

The platform uses rule-based detection techniques to identify suspicious user activities, failed login attempts, IAM changes, unusual API activity, and other security-related events.

The project aims to provide centralized security monitoring through a Streamlit dashboard with alert management, behaviour analysis, and severity classification.

## 🎯 2. Project Objectives

- Monitor AWS account activities using AWS CloudTrail.
- Automatically collect and process CloudTrail JSON logs.
- Detect potentially suspicious activities using Python-based detection rules.
- Generate security alerts with severity levels.
- Analyze user behaviour and API activities.
- Provide a centralized security monitoring dashboard.
- Identify unusual activities in the AWS environment.

## 🛠️ 3. Technologies Used

| Technology | Purpose |
|---|---|
| Amazon Web Services (AWS) | Cloud platform |
| AWS CloudTrail | Cloud activity monitoring |
| Amazon S3 | CloudTrail log storage |
| Python 3.11 | Application development |
| Boto3 | AWS service integration |
| Pandas | Data processing |
| SQLite | Database storage |
| Streamlit | Dashboard development |
| JSON | CloudTrail log format |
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

## 🔍 5. Main Modules

### 5.1 Detection Engine

The Detection Engine uses Python-based rule detection to identify potentially suspicious activities from AWS CloudTrail events.

**Detection features:**

- [x] Failed Login Detection
- [x] Repeated Failed Login Detection
- [x] Brute Force Attack Detection
- [x] IAM Privilege Escalation Detection
- [x] IAM Policy Modification Detection
- [x] Access Key Creation Detection
- [x] Suspicious API Activity Detection
- [x] S3 Bucket Policy Change Detection
- [x] CloudTrail Tampering Detection
- [x] Unusual API Activity Detection
- [x] Unusual IP / Region Detection

*Note: Detection rules have been implemented and are undergoing testing and refinement.*

### 5.2 Alert Management

Planned features:

- [ ] Create Alerts Database Table
- [ ] Automatic Alert Generation
- [ ] Store Username / Identity
- [ ] Store Event / Action
- [ ] Store Source IP
- [ ] Store Timestamp
- [ ] Store Suspicious Reason
- [ ] Store Severity
- [ ] Avoid Duplicate Alerts
- [ ] Alert Investigation Details

### 5.3 Behaviour Analysis

Planned features:

- [ ] User Activity Tracking
- [ ] Identity-wise Event Analysis
- [ ] Failed Login Pattern Analysis
- [ ] API Frequency Analysis
- [ ] Unusual Activity Detection
- [ ] New IP Detection
- [ ] Normal vs Suspicious Behaviour Comparison

### 5.4 Severity Analysis

Planned features:

- [ ] Critical Severity Classification
- [ ] High Severity Classification
- [ ] Medium Severity Classification
- [ ] Low Severity Classification
- [ ] Rule-based Severity Assignment
- [ ] Severity-wise Alert Count

### 5.5 Dashboard Enhancement

Planned features:

- [ ] Overview Page Enhancement
- [ ] All Events Page
- [ ] Security Alerts Page
- [ ] Behaviour Analysis Page
- [ ] Severity Analysis Page
- [ ] Event Investigation Page
- [ ] Alert Details View
- [ ] Dashboard Auto Refresh
- [ ] Search and Filtering
- [ ] Charts and Statistics

### 5.6 Automatic Collection

Planned features:

- [ ] Continuous CloudTrail Event Collection
- [ ] Automatic Collector Scheduling
- [ ] Automatic Database Updates
- [ ] Automatic Detection Execution
- [ ] Automatic Alert Generation
- [ ] Dashboard Data Refresh
- [ ] Error Handling and Logging

*Current progress: S3-based CloudTrail log ingestion and database event processing have been implemented and tested. Continuous scheduling and remaining automation features are planned.*

### 5.7 Live Testing with Employee1

Planned testing activities:

- [ ] Successful Login Testing
- [ ] Failed Login Testing
- [ ] Repeated Login Testing
- [ ] Brute Force Detection Testing
- [ ] IAM Privilege Change Testing
- [ ] Suspicious API Testing
- [ ] Alert Generation Verification
- [ ] Severity Verification
- [ ] Dashboard Live Alert Verification
- [ ] False Positive Testing

### 5.8 Final Project Preparation

Planned activities:

- [ ] Complete System Testing
- [ ] Database Validation
- [ ] AWS Permission and Security Review
- [ ] Error Handling Verification
- [ ] Bug Fixing
- [ ] System Architecture Diagram
- [ ] Data Flow Diagram
- [ ] Project Screenshots
- [ ] Project Documentation
- [ ] Project Report
- [ ] Presentation Slides
- [ ] Viva Questions and Answers
- [ ] Final Demonstration Preparation

## 📂 6. Project Structure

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
└── README.md
```

*The project structure may be updated as development progresses.*

## ⚙️ 7. Installation and Setup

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

Do not upload AWS access keys or secret keys to GitHub.

### Step 7: Run the Application

Run the main Python application:

```bash
python main.py
```

Launch the Streamlit dashboard:

```bash
streamlit run dashboard.py
```

## 🔐 8. Security Considerations

- Keep AWS credentials and secret keys private.
- Follow the principle of least privilege when configuring IAM permissions.
- Do not upload AWS credentials to GitHub.
- Do not upload local database files or raw CloudTrail logs.
- Protect sensitive account information and user activity.
- Perform security testing in a controlled AWS environment.

## 🚀 9. Future Enhancements

- Advanced user behaviour analysis.
- Automated alert investigation.
- Improved detection accuracy.
- Continuous security monitoring.
- Scheduled CloudTrail collection.
- Interactive security analytics.
- Enhanced dashboard visualizations.
- False-positive reduction.

## 🎓 10. Project Information

**Project Title:** Cloud Attack Detection Platform

**Subtitle:** Cloud Security Monitoring and Suspicious Activity Detection

**Project Type:** College Final Year Project

**Development Status:** In Progress

**Cloud Platform:** Amazon Web Services (AWS)

**Programming Language:** Python

---

*This project is being developed for educational purposes to understand cloud security monitoring, AWS CloudTrail event analysis, and suspicious activity detection.*