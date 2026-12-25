---
# A small plant with one production line. Plant networks are 198.51.100.0/24
# (RFC 5737); the office network is 2001:db8:100::/48 (RFC 3849). Remote
# vendors connect from 203.0.113.0/24.
zones:
  - name: enterprise
    description: "Purdue level 4: office laptops and business systems (corp-*)."
    selectors:
      - "cidr:2001:db8:100::/48"
      - "host:corp-*"
  - name: plant-dmz
    description: "Purdue level 3.5: the remote access jump host and the historian replica the office reads."
    selectors:
      - "cidr:198.51.100.0/28"
      - "host:jump-*"
      - "host:hist-dmz-*"
  - name: operations
    description: "Purdue level 3: the plant historian and operations workstations (ops-ws-*)."
    selectors:
      - "cidr:198.51.100.16/28"
      - "host:hist-01"
      - "host:ops-ws-*"
  - name: supervisory
    description: "Purdue level 2: the HMI and the engineering workstation."
    selectors:
      - "cidr:198.51.100.32/27"
      - "host:hmi-*"
      - "host:ews-*"
  - name: control
    description: "Purdue level 1: the line's controllers (plc-*), spoken to over Modbus/TCP."
    selectors:
      - "cidr:198.51.100.64/27"
      - "host:plc-*"
---

The plant's network zones, one per Purdue level.
