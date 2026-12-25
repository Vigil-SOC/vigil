---
links:
  # The HMI and the engineering workstation speak Modbus/TCP to the controllers.
  - from: zone:supervisory
    to: zone:control
    service: 502
  - from: administrators:Line 2 controllers
    to: crown_jewel:Line 2 controllers
    service: 502
  - from: zone:supervisory
    to: zone:operations
    service: 443
  - from: zone:operations
    to: zone:plant-dmz
    service: 443
  - from: zone:enterprise
    to: zone:plant-dmz
    service: 443
  # Vendors reach the jump host over the VPN, and only the jump host.
  - from: internet
    to: zone:plant-dmz
    service: 443
---

Traffic this plant expects. A link describes what should be there; it
forbids nothing.
