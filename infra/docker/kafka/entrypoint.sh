#!/bin/sh
# Bundled Kafka broker: SASL/PLAIN on every listener, ACLs per client login.
# The logins come from .env (filled by ./start.sh); static users in the JAAS
# config need no credential step on an existing kafka_data volume.
set -eu
for v in BROKER_ADMIN_PASSWORD VIGIL_PASSWORD PRODUCER_PASSWORD; do
    eval "[ -n \"\${$v:-}\" ]" || {
        echo "kafka: $v is empty; run ./start.sh (it fills the Kafka logins in .env) and recreate this container" >&2
        exit 1
    }
done

M=org.apache.kafka.common.security.plain.PlainLoginModule
USERS="user_admin=\"$BROKER_ADMIN_PASSWORD\" user_vigil=\"$VIGIL_PASSWORD\" user_producer=\"$PRODUCER_PASSWORD\""
# The broker and controller also sign in to each other as admin (a super user).
SELF="username=\"admin\" password=\"$BROKER_ADMIN_PASSWORD\""
export KAFKA_LISTENER_NAME_HOST_PLAIN_SASL_JAAS_CONFIG="$M required $USERS;"
export KAFKA_LISTENER_NAME_INTERNAL_PLAIN_SASL_JAAS_CONFIG="$M required $SELF $USERS;"
export KAFKA_LISTENER_NAME_CONTROLLER_PLAIN_SASL_JAAS_CONFIG="$M required $SELF $USERS;"

# A client properties file for the admin login, readable only inside this
# container: `docker exec` it to create topics without copying the credential.
ADMIN=/tmp/admin.properties
(umask 077; printf 'security.protocol=SASL_PLAINTEXT\nsasl.mechanism=PLAIN\nsasl.jaas.config=%s required %s;\n' "$M" "$SELF" > "$ADMIN")

# ACLs live in the broker's metadata log. Re-adding is idempotent, so run them
# on every start, once the broker answers.
(
    A="/opt/kafka/bin/kafka-acls.sh --bootstrap-server kafka:29092 --command-config $ADMIN --force --add"
    for i in $(seq 60); do
        if $A --allow-principal User:vigil --operation Read --operation Describe --topic '*' >/dev/null 2>&1 \
            && $A --allow-principal User:vigil --operation Read --group vigil-soc >/dev/null 2>&1 \
            && $A --allow-principal User:producer --operation Write --operation Describe --topic '*' >/dev/null 2>&1; then
            echo "kafka: ACLs set (vigil reads, producer writes)"; exit 0
        fi
        sleep 5
    done
    echo "kafka: could not set ACLs after 5 min" >&2
) &

exec /__cacert_entrypoint.sh /etc/kafka/docker/run
