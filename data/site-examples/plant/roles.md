---
roles:
  - name: OTController
    selectors:
      - "host:plc-*"
  - name: OTHumanMachineInterface
    selectors:
      - "host:hmi-*"
  - name: OTEngineeringWorkstation
    description: The one host expected to write programs and setpoints to the controllers.
    selectors:
      - "host:ews-*"
  - name: Server
    description: Plant historian and its DMZ replica.
    selectors:
      - "host:hist-*"
  - name: VPNServer
    also: [jump host]
    selectors:
      - "host:jump-01"
---

What each system is.
