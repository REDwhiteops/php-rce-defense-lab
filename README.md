# PHP RCE Defense Lab (Webshell Detection & Hardening)

An advanced, defensive cybersecurity project for detecting suspicious PHP webshell/RCE patterns in web directories. Built for **authorized security audits, incident response learning, and secure development practice**.

> ⚠️ **Ethical use only.** This project is for defensive analysis on systems you own or have explicit permission to test. It does **not** include a functional webshell.

## Why this project
PHP webshells remain a common post-exploitation artifact after web app compromise. This lab demonstrates:
- How common PHP RCE/webshell indicators look (sanitized)
- How to detect them with rule-based scanning
- How to respond and harden a PHP hosting environment

## Features
- Rule-based scanner for suspicious PHP patterns (obfuscation, dangerous execution functions, hidden eval chains)
- Severity scoring (`low`, `medium`, `high`, `critical`)
- JSON and human-readable reports
- CI-friendly exit codes (fail on findings threshold)
- Allowlist support to reduce noise
- Sanitized test fixtures (inert samples) + local test script
- Hardening and incident-response notes

## Project Structure
```text
.
├── detector/
│   └── scan.py              # CLI scanner
├── docs/
│   ├── hardening-checklist.md
│   └── incident-response.md
├── samples/
│   ├── benign/              # benign PHP examples
│   └── suspicious/          # INERT sanitized fixtures for detector testing
├── tests/
│   └── run_tests.sh         # basic functional tests
└── README.md
```

## Detection Rules (examples)
- Dangerous execution functions: `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`
- Dynamic code execution: `eval`, `assert`, `create_function`, `preg_replace /e` patterns
- Obfuscation indicators: `base64_decode`, `gzinflate`, `str_rot13`, `chr()` chains, long encoded blobs
- Stealth indicators: hidden files, suspicious file names, `$_REQUEST/$_POST/$_GET` wired into execution sinks

## Usage
```bash
# Scan a directory (human-readable)
python3 detector/scan.py --path /var/www/html

# JSON report
python3 detector/scan.py --path ./samples --json

# Fail CI/build if high+ findings exist
python3 detector/scan.py --path ./samples --fail-on high
```

## Example Output
```text
PHP RCE/Webshell Indicator Scan
Target: /tmp/gh-work/php-rce-defense-lab/samples
============================================================
[CRITICAL] CORRELATED_INPUT_AND_EXEC - suspicious/command-exec-fixture.php:1
  File contains both user input and dynamic execution/command functions (high-risk combination)
  > Correlation: user input + execution sink found in same file
[CRITICAL] PHP_DYNAMIC_EVAL - suspicious/obfuscated-eval-fixture.php:6
  Dynamic code execution primitive (eval/assert/create_function)
  > // eval($code); // intentionally disabled
[HIGH] PHP_EXEC_FUNCTION - suspicious/command-exec-fixture.php:5
  Potential command execution function
  > // system($cmd); // intentionally disabled
...
Summary:
  Total findings : 11
  Affected files : 4
  Max severity   : critical
  By severity    : {'low': 0, 'medium': 4, 'high': 4, 'critical': 3}
```

A full JSON example is available at `examples/scan-report.example.json`.

## CI
A GitHub Actions workflow (`.github/workflows/tests.yml`) runs the detector tests on push/PR.

### Options
- `--path <dir>`: directory to scan (required)
- `--json`: output JSON
- `--fail-on <low|medium|high|critical>`: exit with code 2 if findings at/above threshold
- `--exclude <glob>`: exclude pattern (repeatable)
- `--max-size-kb <n>`: skip files larger than N KB (default: 1024)

## Run Tests
```bash
bash tests/run_tests.sh
```

## Safe-by-Design Notes
- `samples/suspicious/` fixtures are **inert text-like PHP fixtures** for detection testing and are intentionally non-operational.
- The scanner is read-only; it does not execute scanned files.
- Use this project to improve defense, auditing, and monitoring.

## Hardening Recommendations (summary)
- Disable dangerous PHP functions where not needed (`disable_functions`)
- Enforce least privilege on web roots (no write access for web user where possible)
- Block execution in upload directories
- Monitor file integrity and web logs
- Patch CMS/plugins and remove unused admin panels
- Use WAF rules and outbound egress restrictions

See: `docs/hardening-checklist.md` and `docs/incident-response.md`

## Author
**REDwhiteops** - Web/Backend Developer & Cybersecurity Enthusiast
