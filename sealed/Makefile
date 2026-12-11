BASE_IMAGE ?= registry.redhat.io/rhel10/rhel-bootc:10.3
REGISTRY ?= localhost
TAG ?= latest
TYPES := stunnel nginx haproxy ssh

PACKAGES_stunnel := stunnel
PACKAGES_nginx := nginx
PACKAGES_haproxy := haproxy
PACKAGES_ssh := openssh-server

SERVICE_stunnel := stunnel
SERVICE_nginx := nginx
SERVICE_haproxy := haproxy
SERVICE_ssh := sshd

.PHONY: keygen build-% seal-% build-all seal-all lint-% verify-% status clean help

help:
	@echo "PQC Sealed Images — Make targets"
	@echo ""
	@echo "  make keygen              Generate test Secure Boot keys"
	@echo "  make build-stunnel       Build stunnel base image"
	@echo "  make build-all           Build all 4 base images"
	@echo "  make seal-stunnel        Seal stunnel image (requires base)"
	@echo "  make seal-all            Seal all 4 images"
	@echo "  make lint-stunnel        Lint stunnel base image"
	@echo "  make status              Show local image inventory"
	@echo "  make clean               Remove all pqc images"
	@echo ""
	@echo "Variables: BASE_IMAGE, REGISTRY, TAG"
	@echo "  make build-stunnel BASE_IMAGE=quay.io/centos-bootc/centos-bootc:stream10"

keygen:
	bash generate-keys.sh

build-%:
	podman build \
		--build-arg BASE_IMAGE=$(BASE_IMAGE) \
		--build-arg IMAGE_TYPE=$* \
		--build-arg EXTRA_PACKAGES=$(PACKAGES_$*) \
		--build-arg SERVICE_NAME=$(SERVICE_$*) \
		-t $(REGISTRY)/$*-pqc-base:$(TAG) \
		-f Containerfile.base .

build-all: $(addprefix build-,$(TYPES))

seal-%: keys/db.key
	podman build \
		--cap-add SYS_ADMIN \
		--secret id=secureboot_key,src=keys/db.key \
		--secret id=secureboot_cert,src=keys/db.crt \
		--build-arg IMAGE_TYPE=$* \
		--build-arg BASE_REGISTRY=$(REGISTRY) \
		-t $(REGISTRY)/$*-pqc-sealed:$(TAG) \
		-f Containerfile.sealed .

seal-all: $(addprefix seal-,$(TYPES))

lint-%:
	podman run --rm $(REGISTRY)/$*-pqc-base:$(TAG) bootc container lint

keys/db.key:
	bash generate-keys.sh

status:
	@podman images --filter "reference=*pqc*" \
		--format "table {{.Repository}}:{{.Tag}}\t{{.Size}}\t{{.Created}}"

clean:
	@for t in $(TYPES); do \
		podman rmi -f $(REGISTRY)/$${t}-pqc-base:$(TAG) 2>/dev/null || true; \
		podman rmi -f $(REGISTRY)/$${t}-pqc-sealed:$(TAG) 2>/dev/null || true; \
	done
	@echo "Cleaned PQC images"
