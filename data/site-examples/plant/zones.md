---
# A small plant with one production line. Plant networks are 198.51.100.0/24
# (RFC 5737); the office network is 2001:db8:100::/48 (RFC 3849). Remote
# vendors connect from 203.0.113.0/24.
zones:
  - name: enterprise
    level: 4
    description: "Office laptops and business systems (corp-*)."
    selectors:
      - "cidr:2001:db8:100::/48"
      - "host:corp-*"
  - name: plant-dmz
    level: "3.5"
    description: "The remote access jump host and the historian replica the office reads."
    selectors:
      - "cidr:198.51.100.0/28"
      - "host:jump-*"
      - "host:hist-dmz-*"
  - name: operations
    level: 3
    description: "The plant historian and operations workstations (ops-ws-*)."
    selectors:
      - "cidr:198.51.100.16/28"
      - "host:hist-01"
      - "host:ops-ws-*"
  - name: supervisory
    level: 2
    description: "The HMI and the engineering workstation."
    selectors:
      - "cidr:198.51.100.32/27"
      - "host:hmi-*"
      - "host:ews-*"
  - name: control
    level: 1
    description: "The line's controllers (plc-*), spoken to over Modbus/TCP."
    selectors:
      - "cidr:198.51.100.64/27"
      - "host:plc-*"
---

The plant's network zones, one per Purdue level.
