---
# A small office on 192.0.2.0/24 (RFC 5737). Users sign in as name@example.corp.
zones:
  - name: infrastructure
    description: Backup and vulnerability scanning servers (bkp-01, scan-01).
    selectors:
      - "cidr:192.0.2.0/28"
      - "host:bkp-*"
      - "host:scan-*"
  - name: applications
    description: Line-of-business application servers (app-*).
    selectors:
      - "cidr:192.0.2.32/29"
      - "host:app-*"
  - name: finance
    description: The finance team's laptops (fin-lt-*).
    selectors:
      - "cidr:192.0.2.40/29"
      - "host:fin-lt-*"
---

The office's network zones. Each zone is matched by an address range and
host names.
