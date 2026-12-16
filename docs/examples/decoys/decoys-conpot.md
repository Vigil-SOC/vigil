---
decoys:
  - name: plant-plc-decoy
    kind: ot_device
    place: plant-floor               # a zone the site declares
    reported_by: Conpot PLC read     # the SIEM rule's name
    identified_by: [ip:10.40.0.10]   # Conpot's own address: the decoy, never its reader
---
Conpot (https://github.com/mushorg/conpot), run by the site in the plant-floor
zone as a PLC no task talks to. Its JSON event log goes to Elasticsearch through
Filebeat, and the Elastic Security rule "Conpot PLC read" alerts on any request.
See docs/decoys.md#conpot-an-ot-decoy.
