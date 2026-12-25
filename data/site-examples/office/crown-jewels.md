---
crown_jewels:
  - name: Backups
    mission: Restore the business after ransomware or a lost server.
    zone: infrastructure
    why: The only copy of last month's data. An attacker who reaches it can make ransomware unrecoverable.
    selectors:
      - "host:bkp-01"
      - "ip:192.0.2.10"
    administered_by:
      - "user:svc-backup"
  - name: Supplier payments
    mission: Approve and send supplier payments.
    zone: finance
    why: The finance laptops approve payments and receive invoices by mail.
    selectors:
      - "host:fin-lt-*"
---

What this office cannot lose.
