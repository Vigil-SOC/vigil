---
roles:
  - name: LaptopComputer
    selectors:
      - "host:fin-lt-*"
  - name: Server
    description: Backup server; reads admin shares across the office every night.
    selectors:
      - "host:bkp-01"
  - name: VulnerabilityScanner
    description: Runs the weekly scheduled port scan.
    selectors:
      - "host:scan-01"
  - name: ServiceAccount
    selectors:
      - "user:svc-backup"
      - "user:svc-reporting"
  - name: DomainUserAccount
    selectors:
      - "email:*@example.corp"
---

What each system and account is.
