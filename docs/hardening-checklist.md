# PHP Hardening Checklist (RCE / Webshell Prevention)

## 1. PHP Runtime
- [ ] Disable dangerous functions if not required: `exec`, `shell_exec`, `system`, `passthru`, `popen`, `proc_open`, `pcntl_exec`
- [ ] Set `allow_url_include=Off`
- [ ] Set `allow_url_fopen=Off` when not needed
- [ ] Restrict `open_basedir` to application paths
- [ ] Disable `display_errors` in production; log errors securely
- [ ] Keep PHP and extensions patched

## 2. Filesystem & Permissions
- [ ] Web user should not have write access to code directories
- [ ] Make upload directories non-executable (web server config)
- [ ] Use least-privilege file ownership (deploy user vs runtime user)
- [ ] Monitor for new/changed `.php` files in web roots

## 3. Web Server
- [ ] Deny execution in `/uploads`, `/cache`, `/tmp` web-accessible paths
- [ ] Disable directory listing
- [ ] Limit request methods and upload types
- [ ] Use WAF/mod_security rules for common webshell patterns

## 4. App Security
- [ ] Validate and sanitize all user input
- [ ] Avoid dynamic `include/require` with user-controlled paths
- [ ] Use secure auth/session controls
- [ ] Keep CMS/plugins/themes updated; remove unused ones

## 5. Monitoring & Response
- [ ] Centralize web server/PHP logs
- [ ] Alert on suspicious POSTs to new PHP files
- [ ] File integrity monitoring (FIM)
- [ ] Regular malware/webshell scans
