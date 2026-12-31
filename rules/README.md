# Detection Rules

POWERPLAYER Sentinel includes:

- **9 built-in secret detection rules** (`SENTINEL-SEC-001` to `SENTINEL-SEC-009`) with automatic redaction, placeholder filtering, entropy checks, and `sentinel:ignore` / `nosecret` suppression.
- **10 built-in static vulnerability rules** (`SENTINEL-VULN-001` to `SENTINEL-VULN-010`) covering SQL injection, command injection, path traversal, unsafe deserialization, insecure cryptography, insecure TLS, dangerous shell/eval execution, unsafe temp files, insecure permissions, and auth/authz misconfigurations.

## Custom Secret Rules (JSON)

Custom rules follow `sentinel_secrets::CustomSecretRule`:

```json
{
  "id": "CUSTOM-001",
  "name": "Example Internal Token",
  "description": "Detects example internal token prefixes.",
  "pattern": "\\b(MYAPP_[A-Z0-9]{16})\\b",
  "severity": "high",
  "confidence": "high",
  "remediation": "Revoke the token and store it in a secrets manager."
}
```
