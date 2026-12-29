# Security Policy

## Supported Versions

Only the latest minor release (`1.x`) receives security fixes.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (especially credential exposure, privilege escalation, or API authentication bypass).

Instead, report vulnerabilities privately via GitHub Security Advisories (`Security` -> `Advisories` -> `Report a vulnerability`) on this repository. We aim to acknowledge reports within 72 hours.

## Security Best Practices for Deployments

1. **Protect `config.yaml`**: Ensure `chmod 600` (readable only by root / the service account) since it stores PPPoE passwords or IPoE Option 60 credentials.
2. **Restrict External Controller (`api.listen`)**: Keep `api.listen: "127.0.0.1:5141"` unless LAN access is needed. If exposing to your LAN (e.g. Docker on a NAS), **always set a strong `api.secret`** and keep `api.lan_only: true` so public IPs are rejected.
3. **Never paste raw configs or `.pcap` files into public issues**: Use `iptv-bridge doctor --redact` to produce a sanitized diagnostic report before opening an issue.
