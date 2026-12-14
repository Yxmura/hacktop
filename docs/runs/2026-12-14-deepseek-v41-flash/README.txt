Hacktop evidence bundle

run: run_811540783b51
events.jsonl is hash-chained; each entry signs the previous hash.
artifacts/ is content-addressed (filename = sha256 prefix).

Verify with:  hx log verify --run run_811540783b51
Replay with:  hx replay run_811540783b51
