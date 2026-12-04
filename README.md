Advanced Endpoint Forensic and Memory Analysis Toolkit – Python-based macOS forensic triage with evidence collection, SHA-256 integrity verification, tamper detection and HTML reporting.
Advanced Endpoint Forensic and Memory Analysis Toolkit

Project Overview

The Advanced Endpoint Forensic and Memory Analysis Toolkit is a Python-based project developed as part of the Minor Degree Course in Cyber Security (MDC-CS-501).

The project focuses on endpoint forensic triage by collecting important system information, organising digital evidence, checking evidence integrity and generating forensic reports.

Key Features

- System Information Collection: Collects relevant system details.
- Process Monitoring: Collects information about running processes.
- Network Information: Collects network connection details.
- User Information: Records logged-in user information.
- System Logs: Collects relevant system log information.
- Evidence Management: Organises collected evidence into case folders.
- SHA-256 Integrity Verification: Generates and verifies evidence hashes.
- Tamper Detection: Identifies changes to evidence files through hash comparison.
- HTML Forensic Report: Generates a structured report for review.
- Memory Analysis Component: Includes a memory-analysis interface associated with Volatility 3. Complete live RAM acquisition and memory analysis are not claimed in the demonstrated version.

Technologies Used

- Python
- Python standard-library modules
- SHA-256 hashing
- HTML
- macOS
- Volatility 3 (memory-analysis component)

Repository Structure

- "main.py" – Main Python entry point
- "triage/" – Project modules
- "tests/" – Testing files
- "requirements.txt" – Python dependencies
- ".gitignore" – Git-excluded files

Installation

1. Clone the repository:
   
   git clone https://github.com/parasslathia/endpoint-forensic-triage-kit.git

2. Open the project directory:
   
   cd endpoint-forensic-triage-kit

3. Create a Python virtual environment:
   
   python3 -m venv venv

4. Activate the environment:
   
   source venv/bin/activate

5. Install the dependencies:
   
   pip install -r requirements.txt

Project Testing

The project includes testing files and integrity-verification functionality. The verification process compares recorded SHA-256 hashes with the current evidence files to identify modifications.

Platform

The project is developed for macOS.

Academic Information

Course: Minor Degree Course in Cyber Security (MDC-CS-501)
Semester: V
Batch: 2024–2028
Department: Computer Science and Engineering
Institute: Model Institute of Engineering and Technology (MIET), Jammu

Source Code

"GitHub Repository" (https://github.com/parasslathia/endpoint-forensic-triage-kit)

---

Academic project developed for the MDC Cyber Security course.
