# Run all API-Sentinel tests and benchmarks for Meet's modules
python -m unittest discover -s masking/tests -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

python -m unittest discover -s testbed/tests -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

python -m testbed.attacks.run_suite
python -m testbed.benchmarks.latency_audit
