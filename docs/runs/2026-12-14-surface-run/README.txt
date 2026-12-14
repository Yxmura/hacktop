Hacktop evidence bundle

run: run_738aada29c82
events.jsonl is hash-chained; each entry signs the previous hash.
artifacts/ is content-addressed (filename = sha256 prefix).

Verify with:  hx log verify --run run_738aada29c82
Replay with:  hx replay run_738aada29c82
