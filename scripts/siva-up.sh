#!/usr/bin/env bash
# Builds (if needed) and starts a local SiVa from open-eid/SiVa at a pinned tag. See
# docs/testing.md for what to expect from it.
#
# siva-demo.eesti.ee sits behind a Cloudflare challenge and 403s anything that isn't a browser,
# so we can't test against it.
#
# TEST mode comes from SPRING_PROFILES_ACTIVE=test, which points the trusted-list loader at the
# demo LOTL. -Ddigidoc4j.mode=TEST does nothing here. Details in docs/testing.md.
set -euo pipefail

SIVA_TAG="release-3.10.3"
IMAGE_TAG="siva-webapp:3.10.3"
CONTAINER_NAME="estsign-siva"
PORT="${SIVA_PORT:-8080}"
CHECKOUT_DIR="${SIVA_CHECKOUT_DIR:-$(mktemp -d)/SiVa}"

if docker image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
    echo "Image $IMAGE_TAG already present, skipping build."
else
    echo "Building $IMAGE_TAG from open-eid/SiVa@$SIVA_TAG (this takes several minutes: Maven + JDK 17+ build, then a Spring Boot buildpack image build)..."

    if ! command -v java >/dev/null 2>&1; then
        echo "ERROR: JDK 17+ is required to build SiVa (Maven wrapper included, JDK is not)." >&2
        exit 1
    fi
    java_version="$(java -version 2>&1 | head -1)"
    echo "Using: $java_version"

    git clone --branch "$SIVA_TAG" --depth 1 https://github.com/open-eid/SiVa.git "$CHECKOUT_DIR"
    (
        cd "$CHECKOUT_DIR"
        ./mvnw clean install -DskipTests
        ./mvnw spring-boot:build-image -pl siva-parent/siva-webapp -DskipTests
    )
    docker tag siva-webapp:latest "$IMAGE_TAG"
    docker rmi siva-webapp:latest
fi

if docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER_NAME"; then
    echo "Removing existing $CONTAINER_NAME container..."
    docker rm -f "$CONTAINER_NAME" >/dev/null
fi

echo "Starting $CONTAINER_NAME on port $PORT (TEST mode: SPRING_PROFILES_ACTIVE=test)..."
docker run -d --name "$CONTAINER_NAME" -p "$PORT:8080" -e SPRING_PROFILES_ACTIVE=test "$IMAGE_TAG" >/dev/null

echo -n "Waiting for it to become healthy"
for _ in $(seq 1 60); do
    if curl -sf "http://localhost:$PORT/monitoring/health" >/dev/null 2>&1; then
        echo
        # Health can come up before the TEST mode line is logged, so retry for a bit.
        mode_confirmed=false
        for _ in $(seq 1 10); do
            # Not piped into grep -q: with pipefail, grep's early exit SIGPIPEs docker logs and
            # the pipeline fails even on a match.
            container_log="$(docker logs "$CONTAINER_NAME" 2>&1)"
            if grep -q "DigiDoc4J will be executed in <TEST> mode" <<< "$container_log"; then
                mode_confirmed=true
                break
            fi
            sleep 1
        done
        if [ "$mode_confirmed" = true ]; then
            echo "Confirmed from startup log: DigiDoc4J will be executed in <TEST> mode."
        else
            echo "WARNING: did not find the expected '<TEST> mode' line in the startup log." >&2
            echo "SiVa may be validating against the PRODUCTION trust list. Check 'docker logs $CONTAINER_NAME'." >&2
        fi
        echo "SiVa is up: http://localhost:$PORT/validate"
        exit 0
    fi
    echo -n "."
    sleep 2
done

echo
echo "ERROR: SiVa did not become healthy within 120s. Check 'docker logs $CONTAINER_NAME'." >&2
exit 1
