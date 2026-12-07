# Makefile for RCN Kubernetes CUE schema & policy validation.
#
# Override CUE if cue is not on PATH, e.g.:
#   make validate CUE="go run cuelang.org/go/cmd/cue@v0.16.1"
CUE ?= $(shell command -v cue 2>/dev/null || echo "go run cuelang.org/go/cmd/cue@v0.16.1")
SCHEMA := rcn_k8s.cue
K8S_DIR := ..

.PHONY: all validate fmt vet-manifests vet-kustomize test-negative

all: validate

validate:
	./validate.sh

fmt:
	$(CUE) fmt $(SCHEMA)

vet-manifests:
	@for f in $(K8S_DIR)/*.yaml; do \
		$(CUE) vet -c -d '#Resource' $(SCHEMA) "$$f"; \
	done

vet-kustomize:
	kubectl kustomize $(K8S_DIR) | $(CUE) vet -c -d '#Resource' $(SCHEMA) yaml: -

test-negative:
	@for f in testdata/*.yaml; do \
		if $(CUE) vet -c -d '#Resource' $(SCHEMA) "$$f" >/dev/null 2>&1; then \
			echo "FAIL: $$f unexpectedly passed"; exit 1; \
		fi; \
	done
	@echo "All negative fixtures rejected."
