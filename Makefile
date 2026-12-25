# Eidolon unified task runner
# Usage: make <target>

.PHONY: default build seeds quick full verify-pocs poc clean distclean ci

default: build

# Build all dependencies and Eidolon
build:
	bash scripts/build_deps.sh
	bash scripts/build_eidolon.sh

# Generate seed corpus
seeds:
	python3 seeds/generate_seeds.py

# Run quick end-to-end verification (RQ1-RQ3 + ablations + PoC verification)
quick: build seeds
	bash experiments/run_all.sh --quick

# Run full experiment suite (24h RQ3 x 30 reps, 12h ablations)
full: build seeds
	bash experiments/run_all.sh --full

# Verify all PoCs reproduce
verify-pocs: build
	python3 experiments/verify_pocs.py

# Build and run a specific library's PoCs (e.g., make poc lib=tfhe)
poc: build
ifndef lib
	$(error lib is not set. Usage: make poc lib=<openfhe|helib|seal|tfhe>)
endif
	bash bug_reports/$(lib)/poc/build.sh --run

# Clean build artifacts (keep third_party deps)
clean:
	rm -rf build/
	rm -rf results/runs/
	rm -f crashes_*.log crash-* slow-unit-* timeout-* helib.log

# Clean everything including third_party
distclean: clean
	rm -rf third_party/

# Run CI checks locally
ci:
	python3 -m py_compile seeds/generate_seeds.py experiments/run_rq1_bugs.py experiments/run_rq2_valid_inputs.py experiments/run_rq3_coverage.py experiments/run_ablations.py experiments/verify_pocs.py
	bash -n scripts/build_deps.sh
	bash -n scripts/build_eidolon.sh
	bash -n experiments/run_all.sh
	bash -n bug_reports/openfhe/poc/build.sh
	bash -n bug_reports/helib/poc/build.sh
	bash -n bug_reports/seal/poc/build.sh
	bash -n bug_reports/tfhe/poc/build.sh
	python3 experiments/verify_pocs.py
