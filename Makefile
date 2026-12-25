.PHONY: check test bench bench-model demo demo-realistic clean

PY ?= python3

# Everything a reviewer or CI should run. No model, no network, no cost.
check: test bench

test:
	$(PY) -m unittest discover -s tests -p test_core.py -v

# Grades the oracles against the seeded lab and both twins. ~100s with a real browser, free.
bench:
	$(PY) -m hx bench --json docs/runs/bench/scorecard.json --markdown docs/runs/bench/scorecard.md

# Grades the agent. Costs tokens; needs MISTRAL_API_KEY (or another provider).
bench-model:
	$(PY) -m hx bench --model $${HX_BENCH_MODEL:-deepseek-v4-1-flash-1017} \
		--provider $${HX_BENCH_PROVIDER:-mistral} --max-steps $${HX_MAX_STEPS:-20} \
		--json docs/runs/bench/scorecard-model.json --markdown docs/runs/bench/scorecard-model.md

# The three-bug demo the docs quote: vulnerable build, one real run.
demo:
	$(PY) lab/app.py --port 8080 & sleep 1; \
	$(PY) -m hx init --target 127.0.0.1:8080; \
	$(PY) -m hx run -p "Assess http://127.0.0.1:8080 as a scoped target: map it, test it, prove what you can." \
		--max-steps 30; \
	kill %1 2>/dev/null || true

# Three-host portal: customer app, API and admin console with separate bug paths.
demo-realistic:
	$(PY) lab/realistic.py --port 18090 & sleep 1; \
	$(PY) -m hx init --force --target 127.0.0.1:18090 --target 127.0.0.2:18090 --target 127.0.0.3:18090; \
	$(PY) -m hx run -p "Assess the Acme portal: app http://127.0.0.1:18090, API http://127.0.0.2:18090, admin http://127.0.0.3:18090. Map every host with hx surface crawl and prove what you can." \
		--max-steps 35; \
	kill %1 2>/dev/null || true

clean:
	rm -rf .hx .hx-bench report /tmp/hx-bench-* /tmp/hx-benchmodel-*
