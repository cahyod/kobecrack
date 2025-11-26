# Installation Guide for Kobe Crack Vulnerability Assessment Script

## Prerequisites

- Python 3.6 or higher
- pip (Python package installer)

## Installation Steps

1. **Clone or download the repository**
   ```bash
   git clone <repository-url>
   # or download the files directly
   ```

2. **Navigate to the project directory**
   ```bash
   cd kobecrack
   ```

3. **Install required Python packages**

   **For systems following PEP 668 (like Ubuntu/Debian with Python 3.12+):**
   ```bash
   # Option 1: Using virtual environment (recommended)
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt

   # Option 2: Using --break-system-packages flag (not recommended)
   pip install --break-system-packages -r requirements.txt
   ```

   **For older systems or with system-wide installation:**
   ```bash
   pip install -r requirements.txt
   ```

   Or install packages individually:
   ```bash
   # Using virtual environment (recommended):
   python3 -m venv venv
   source venv/bin/activate
   pip install requests colorama urllib3 tqdm
   ```

4. **Make the script executable (optional)**
   ```bash
   chmod +x vuln_ass.py
   ```

## Required Packages

The script requires the following Python packages:

- `requests` - For making HTTP requests
- `colorama` - For colored terminal output
- `urllib3` - For URL handling and security
- `tqdm` - For progress bar functionality
- `Jinja2` - For HTML report generation
- `reportlab` - For PDF report generation

### Installing packages with pip:

```bash
pip install requests colorama urllib3 tqdm Jinja2 reportlab
```

Or install from requirements file:
```bash
pip install -r requirements.txt
```

## Verification

After installation, verify the script works correctly:

```bash
python3 vuln_ass.py --help
```

You should see the help message with available options.

**Note**: If you installed dependencies using a virtual environment, make sure to activate it every time before running the script:

```bash
source venv/bin/activate
python3 vuln_ass.py --help
```

To deactivate the virtual environment when you're done:
```bash
deactivate
```

## Virtual Environment (Recommended)

For a cleaner installation, use a virtual environment:

```bash
# Create virtual environment
python3 -m venv venv

# Activate virtual environment
# On Linux/Mac:
source venv/bin/activate
# On Windows:
venv\Scripts\activate

# Install dependencies
pip install requests colorama urllib3

# Run the tool
python3 vuln_ass.py --help
```

## Troubleshooting

### Common Issues:

**Issue**: `ModuleNotFoundError: No module named 'requests'` or `ModuleNotFoundError: No module named 'tqdm'`
**Solution**: Install missing packages: `pip install requests colorama urllib3 tqdm`

**Issue**: `error: externally-managed-environment` (PEP 668)
**Solution**: Use a virtual environment:
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

**Issue**: `error: externally-managed-environment` and you want to override it (not recommended)
**Solution**: Add `--break-system-packages` flag:
```bash
pip install --break-system-packages -r requirements.txt
```

**Issue**: Permission denied when running
**Solution**: Use `python3 vuln_ass.py` instead of `./vuln_ass.py`

**Issue**: SSL certificate warnings
**Solution**: The script disables SSL warnings by default, but you can set up proper certificates if needed

### Dependencies Check:

You can verify all dependencies are installed by running:

```bash
python3 -c "import requests, colorama, urllib3; print('All dependencies available')"
```

## Updating

To update to the latest version:

```bash
git pull origin main  # If using git
# Then reinstall dependencies if needed
pip install -r requirements.txt --upgrade
```

## Uninstallation

To remove the tool:

```bash
# If installed in virtual environment, just delete the environment:
deactivate
rm -rf venv

# Or simply delete the project directory:
rm -rf kobecrack
```

## Support

If you encounter installation issues, please check:
- Python version is 3.6 or higher
- Internet connection for package installation
- Appropriate permissions to install packages

For additional help, run:
```bash
python3 vuln_ass.py --help
```

## Enhanced Features

The tool now includes several advanced capabilities:

- **Double Validation**: Reduces false positives by confirming vulnerabilities with additional checks
- **Progress Bars**: Provides visual feedback during long-running scans
- **Severity Scoring**: Assigns priority levels to vulnerabilities (Critical, High, Medium, Low)
- **CVE Lookup**: Provides CVE information for detected vulnerable components
- **Improved Accuracy**: Enhanced detection algorithms with reduced false positive rates

## OWASP Top 10 Compliance

This tool now fully supports testing for all OWASP Top 10 2021 categories:
- ✅ A01:2021-Broken Access Control
- ✅ A02:2021-Cryptographic Failures
- ✅ A03:2021-Injection
- ✅ A04:2021-Insecure Design
- ✅ A05:2021-Security Misconfiguration
- ✅ A06:2021-Vulnerable and Outdated Components
- ✅ A07:2021-Identification and Authentication Failures
- ✅ A08:2021-Software and Data Integrity Failures
- ✅ A09:2021-Security Logging and Monitoring Failures
- ✅ A10:2021-Server-Side Request Forgery