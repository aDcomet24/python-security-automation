# Python Security Automation

**SDD4005 / SDD4005M MINDSHIFT — Goal-Setting Exercise**

Student: **Liu Tsz Yu Nathan**  
Student ID: **260062919**  
Programme: **IT114103**

---

## Project Goal

Build functional Python scripts for **log parsing** and **basic vulnerability surface scanning** within a 10-week structured plan.

This repository demonstrates the three-stage implementation:

| Stage | Weeks | Focus |
|-------|-------|-------|
| **B1 Kick-start** | 1–3 | Environment setup, Git, basic syntax, file-reader prototype |
| **B2 Progress** | 4–7 | Regex log parsing, error handling, peer review refactoring |
| **B3 Result** | 8–10 | Complete CLI tools, documentation, verified output |

---

## Scripts

### 1. `log_parser.py`
Parses authentication / application logs and extracts failed login attempts.

**Features**
- Multiple regex patterns (SSH auth.log style, generic FAILED LOGIN, simple custom)
- Groups results by source IP
- Shows top offenders and sample timestamps

**Usage**
```bash
python log_parser.py sample_auth.log
```

### 2. `vuln_scanner.py`
Educational TCP port scanner that highlights common risky services.

**Features**
- Concurrent scanning with ThreadPoolExecutor
- Built-in list of common ports + risk notes
- Custom port ranges supported

**Usage**
```bash
# Scan common ports on localhost (safe demo)
python vuln_scanner.py 127.0.0.1

# Scan a specific range
python vuln_scanner.py example.com -p 20-100
```

> **Disclaimer**: Only scan systems you own or have explicit written permission to test.

---

## Quick Start

```bash
git clone https://github.com/aDcomet24/python-security-automation.git
cd python-security-automation
python log_parser.py sample_auth.log
python vuln_scanner.py 127.0.0.1
```

---

## Development Timeline (Simulated Commits)

- **Week 1–2**: Initial repo + basic file reader
- **Week 3–4**: Added regex patterns for failed logins
- **Week 5–6**: Error handling + unit-style testing of patterns
- **Week 7**: Peer review refactor (removed redundant loops)
- **Week 8–9**: Port scanner + concurrent execution
- **Week 10**: README, sample data, final polish

---

## Growth Mindset Notes

- Syntax errors treated as diagnostic feedback
- Switched from passive tutorials → active mini-projects
- Time-blocked 45-minute practice sessions
- Modular testing reduced debugging time significantly

---

*Academic Integrity: This work is original and complies with IVE/HKDI assessment regulations.*
