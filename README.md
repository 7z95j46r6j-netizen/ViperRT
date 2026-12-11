# ViperRT - Network Security Assessment Console

ViperRT is a Python-based network reconnaissance
and security assessment prototype featuring concurrent
TCP port scanning, service identification, banner-based
fingerprinting and heuristic risk classification.

The application provides a terminal-inspired graphical
interface for authorised network security assessments.

## Features

- Hostname-to-IPv4 address resolution.
- TCP port discovery.
- Concurrent network scanning.
- Service identification using predefined port mappings.
- HTTP and HTTPS probing.
- Service banner collection.
- Keyword-based service fingerprinting.
- Rule-based security risk classification.
- Overall exposure risk assessment.
- Colour-coded graphical security reports.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Application development |
| Socket | TCP network communication |
| SSL | TLS communication |
| Threading | Background task execution |
| Concurrent Futures | Concurrent port scanning |
| Tkinter | Graphical user interface |
| Linux | Development environment |
| Git | Version control |

## System Architecture

    Target Input
        |
    Hostname Resolution
        |
    TCP Port Discovery
        |
    Service Banner Collection
        |
    Service Fingerprinting
        |
    Heuristic Risk Analysis
        |
    Graphical Security Report

## Project Structure

    ViperRT/
    ├── main.py
    ├── core/
    │   ├── scanner.py
    │   └── analyzer.py
    ├── .gitignore
    └── README.md

## Module Overview

### main.py

Provides the graphical interface, target resolution,
background task execution and security report display.

### core/scanner.py

Handles TCP connection checks, concurrent port
discovery and service banner collection.

### core/analyzer.py

Provides predefined service mappings, keyword-based
fingerprinting and heuristic risk classification.

## Risk Assessment Methodology

Individual services are assigned heuristic risk
categories based on predefined security rules.

| Risk Category | Score |
|---|---|
| LOW | 1 |
| MEDIUM | 2 |
| HIGH | 3 |

Individual scores are combined to determine
the overall exposure classification.

| Total Score | Classification |
|---|---|
| 0-5 | LOW |
| 6-10 | MEDIUM |
| 11-15 | HIGH |
| 16+ | CRITICAL |

These classifications are educational heuristics,
not confirmed vulnerabilities or CVSS ratings.

## Requirements

- Python 3
- Tkinter
- A graphical desktop environment

The application uses Python standard-library modules.
No third-party pip packages are required.

On Debian-based Linux systems, Tkinter may need
to be installed separately:

    sudo apt install python3-tk

## Usage

Launch the graphical application:

    python3 main.py

Use only within an isolated, authorised test environment.

## Technical Concepts

- TCP/IP networking
- Socket programming
- Concurrent task execution
- Network reconnaissance
- Service identification
- TLS communication
- Rule-based security assessment
- Graphical application development
- Modular software architecture

## Current Limitations

- IPv4 and TCP support only.
- Service mappings do not guarantee service identity.
- Banner fingerprinting is limited to keyword matching.
- TLS certificate validation may prevent banner collection.
- Risk scores do not confirm actual vulnerabilities.
- Unknown services receive a default LOW classification.
- High concurrency may consume significant system resources.
- Background-thread GUI updates may affect stability.
- No CVE database integration or CVSS scoring.
- Not intended as a production-grade security solution.

## Future Improvements

- Configurable scan scope and concurrency.
- Improved resource and exception handling.
- Thread-safe graphical updates.
- More reliable service identification.
- Improved risk assessment methodology.
- Automated testing and report export.

## Ethical Use

ViperRT is an educational cybersecurity prototype.

Use this application only on systems you own or
have explicit permission to assess.

## Development

Recorded source modification dates:
March 2026 - April 2026.

Latest recorded source modification:
6 April 2026.

Developed as a cybersecurity project with
AI-assisted development support.

## Author

Suryansh Singh Parihar

BCA Graduate | Cybersecurity and Computer Science
