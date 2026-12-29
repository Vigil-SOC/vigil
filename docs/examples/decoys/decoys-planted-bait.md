---
decoys:
  - name: web-01-env-file
    kind: record
    place: web-dmz                       # a zone the site declares
    reported_by: Planted env file read   # the SIEM rule's name
    identified_by: [host:web-01]         # the server holding the file
    bait: web-01-payments-key
  - name: web-01-payments-key-use
    kind: credential
    place: web-dmz
    reported_by: http-push-canary
    identified_by: [host:envkey-payments-web01]   # the token's memo
    bait: web-01-payments-key
  - name: web-02-env-file
    kind: record
    place: web-dmz
    reported_by: Planted env file read
    identified_by: [host:web-02]
    bait: web-02-billing-key
  - name: web-02-billing-key-use
    kind: credential
    place: web-dmz
    reported_by: http-push-canary
    identified_by: [host:envkey-billing-web02]
    bait: web-02-billing-key
---
Two fake .env files, one on each internet-facing web server, each holding its
own Canarytokens web-bug URL as an API endpoint. The URLs reach nothing real.
A web server's access log goes to Elasticsearch through Filebeat, and the
Elastic Security rule "Planted env file read" alerts on a request for /.env.
A use of a key is posted by the site's own Canarytokens server to the push
source http-push-canary, whose map puts the token's memo in hostnames.
See docs/decoys.md#planted-bait-in-fake-environment-files.
