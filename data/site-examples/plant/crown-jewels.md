---
crown_jewels:
  - name: Line 2 controllers
    mission: Run the filling line safely and to recipe.
    zone: control
    why: A changed setpoint or program can spoil a batch or harm equipment and people.
    selectors:
      - "host:plc-*"
      - "cidr:198.51.100.64/27"
    depends_on:
      - "host:hmi-01"
    administered_by:
      - "host:ews-01"
  - name: Plant historian
    mission: Keep the production record the plant reports from.
    zone: operations
    selectors:
      - "host:hist-01"
      - "ip:198.51.100.20"
---

What this plant cannot lose.
