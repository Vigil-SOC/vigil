---
links:
  # The nightly backup reads admin shares on the application servers.
  - from: zone:infrastructure
    to: zone:applications
    service: smb
  # The weekly scan touches every zone.
  - from: zone:infrastructure
    to: zone:finance
    service: any
  - from: zone:finance
    to: internet
    service: 443
  - from: administrators:Backups
    to: crown_jewel:Backups
    service: rdp
---

Traffic this office expects. A link describes what should be there; it
forbids nothing.
