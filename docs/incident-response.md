# Webshell / PHP RCE Incident Response (Quick Guide)

## 1. Contain
- Isolate affected host/container or restrict access
- Preserve evidence (logs, files, timestamps)
- Block malicious IPs / suspicious endpoints temporarily

## 2. Identify
- Find newly modified/created PHP files
- Scan for indicators (`eval`, `base64_decode`, `system`, obfuscation)
- Review access logs for exploit entry point (upload, vulnerable plugin, RCE param)
- Check for persistence (cron, reverse shells, new admin users)

## 3. Eradicate
- Remove malicious files (after evidence copy)
- Patch vulnerable app/plugin/config
- Rotate credentials (DB, FTP/SSH, CMS admin, API keys)
- Rebuild from clean source if compromise depth is unclear

## 4. Recover
- Restore clean deployment
- Re-scan before reopening traffic
- Monitor closely for reinfection

## 5. Lessons Learned
- Document root cause and timeline
- Add detections/WAF rules
- Improve deployment permissions and patch process
