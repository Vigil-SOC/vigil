---
decoys:
  - name: dmz-opencanary
    kind: network_service
    place: dmz                       # a zone site/ declares
    reported_by: http-push-opencanary
    identified_by: [host:opencanary-dmz-1]
---

OpenCanary node `opencanary-dmz-1` in the DMZ: fake FTP and SSH logins. No
legitimate user or system has a reason to log in to it.
