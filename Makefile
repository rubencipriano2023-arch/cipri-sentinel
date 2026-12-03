PYTHON ?= python3

.PHONY: test compile demo frontend-build bootstrap-macos verify-release package-release

bootstrap-macos:
	./scripts/bootstrap_macos.sh

test:
	$(PYTHON) -m pytest -q

compile:
	$(PYTHON) -m compileall -q backend ml-engine scripts

demo:
	cd ml-engine && $(PYTHON) generate_synthetic_demo.py
	cd ml-engine && $(PYTHON) audit_research_dataset.py datasets/synthetic_temporal_demo.csv --output artifacts/demo/dataset_audit.json
	cd ml-engine && $(PYTHON) evaluate_prioritization.py datasets/synthetic_temporal_demo.csv --output artifacts/demo --data-classification synthetic --source-description "Fabricated pipeline smoke test only"

frontend-build:
	cd frontend && npm install --no-audit --no-fund && npm run build

verify-release:
	$(PYTHON) scripts/verify_release.py

package-release: verify-release
	$(PYTHON) scripts/package_release.py
