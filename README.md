# Kobe Crack - Enhanced Vulnerability Assessment Script

![Kobe Crack Banner](images/banner-kobecrack.png)

A comprehensive vulnerability assessment tool for web application security testing. This script provides a suite of tests to identify common security vulnerabilities in web applications based on the OWASP Top 10 standards.

## Features

- **SQL Injection Testing**: Tests for SQL injection vulnerabilities using various payloads with double validation
- **Cross-Site Scripting (XSS)**: Tests for reflected XSS vulnerabilities with double validation
- **Local File Inclusion (LFI)**: Tests for local file inclusion vulnerabilities with double validation
- **XML External Entity (XXE) Testing**: Tests for XXE vulnerabilities with various payloads and double validation
- **Insecure Deserialization Testing**: Tests for deserialization vulnerabilities in multiple formats with double validation
- **Command Injection Testing**: Tests for command injection vulnerabilities with double validation
- **Directory Scanning**: Scans for common directories and sensitive files with progress bar
- **Security Headers Analysis**: Checks for important security headers
- **CSRF Detection**: Identifies potential CSRF vulnerabilities
- **Open Redirect Testing**: Tests for open redirect vulnerabilities
- **Clickjacking Testing**: Checks for clickjacking protection
- **SSRF Testing**: Tests for Server-Side Request Forgery vulnerabilities
- **Components with Known Vulnerabilities**: Detects software components with known vulnerabilities and associated CVEs
- **Insufficient Logging & Monitoring**: Checks for inadequate logging and monitoring
- **Authentication Testing**: Tests for authentication weaknesses
- **Information Disclosure Testing**: Identifies information disclosure issues
- **Rate Limit Testing**: Checks for rate limiting implementations with progress bar
- **Multithreaded Scanning**: Faster directory scanning using threads
- **Severity Scoring**: Prioritizes findings with severity levels (Critical, High, Medium, Low)
- **CVE Lookup**: Provides CVE information for detected vulnerable components
- **Progress Bar**: Enhanced user experience with progress indicators
- **Double Validation**: Reduces false positives with confirmation checks
- **Report Generation**: Generates comprehensive reports in multiple formats (JSON, HTML, PDF) with severity and CVE information
- **Multiple Format Support**: Create reports in JSON, HTML, or PDF formats, or generate all formats at once
- **All Formats Option**: Use --all-formats to generate JSON, HTML, and PDF reports simultaneously

## Usage

```bash
python3 vuln_ass.py <URL> [OPTIONS]
```

### Options

- `-t, --threads THREADS`: Maximum number of threads (default: 5)
- `-o, --timeout TIMEOUT`: Request timeout in seconds (default: 10)
- `-v, --verbose`: Enable verbose output
- `-r, --report REPORT`: Report output file (default: vulnerability_report.json)
- `--format FORMAT`: Report format: json, html, or pdf (default: json)
- `--all-formats`: Generate reports in all formats (JSON, HTML, and PDF)

### Examples

```bash
# Basic scan
python3 vuln_ass.py https://example.com

# Scan with 10 threads and 15 second timeout
python3 vuln_ass.py https://example.com -t 10 -o 15

# Verbose scan with custom report name
python3 vuln_ass.py https://example.com -v -r custom_report.json

# Generate HTML report
python3 vuln_ass.py https://example.com --format html

# Generate PDF report
python3 vuln_ass.py https://example.com --format pdf

# Generate all report formats (JSON, HTML, and PDF)
python3 vuln_ass.py https://example.com --all-formats

# Generate report with custom filename in specified format
python3 vuln_ass.py https://example.com -r my_report --format html
```

## Requirements

- Python 3.6 or higher
- Required Python packages (see installation guide)

## Legal Disclaimer

This tool is for educational purposes and authorized security testing only. Users are responsible for compliance with applicable laws. The developer assumes no liability for misuse.

## License

This project is open source for educational purposes.