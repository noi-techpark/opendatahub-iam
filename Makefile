# ENGINE builds the image, COMPOSE runs the stack. With rootless podman:
#   systemctl --user start podman.socket
#   export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/podman/podman.sock
#   make up ENGINE=podman
ENGINE  ?= docker
COMPOSE ?= docker compose

.PHONY: image up down test test-db e2e realm

image:
	$(ENGINE) build -t odh-iam:dev .

up: image
	$(COMPOSE) up -d --no-build

down:
	$(COMPOSE) down -v

test:
	go vet ./...
	go test ./...

# The store tests against a throwaway Postgres on a random port; started with
# --rm, so stopping it removes it.
test-db:
	@set -e; \
	name=iam-test-db-$$$$; \
	$(ENGINE) run -d --rm --name $$name -e POSTGRES_USER=iam -e POSTGRES_PASSWORD=iam -e POSTGRES_DB=iam \
		-p 127.0.0.1::5432 postgres:16-alpine >/dev/null; \
	trap "$(ENGINE) stop $$name >/dev/null" EXIT; \
	until $(ENGINE) exec $$name pg_isready -U iam -h 127.0.0.1 >/dev/null 2>&1; do sleep 1; done; \
	sleep 1; \
	port=$$($(ENGINE) port $$name 5432/tcp | head -n1 | sed 's/.*://'); \
	IAM_TEST_DATABASE_URL=postgres://iam:iam@127.0.0.1:$$port/iam go test -count=1 -v ./internal/store/

# Short caches, so the suite does not wait out the normal propagation delay.
# The browser part needs Firefox.
e2e: image
	IAM_CACHE_TTL=1s IAM_RATE_LIMIT_PER_MINUTE=0 $(COMPOSE) up -d --no-build --force-recreate iam demo-api edge
	go test -tags e2e -count=1 ./e2e/...
	python3 e2e/ui_test.py

# Regenerate the dev realm from a partial export of the real one.
realm:
	scripts/gen-realm.py $(EXPORT) > keycloak/realm-noi-dev.json
