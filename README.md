# last-key-wins

**Find duplicate keys in JSON, YAML, .env and JSONL config before the last
value silently wins.**

Almost every JSON, YAML and dotenv parser accepts a repeated key in the same
mapping and quietly keeps the last value. So this config does not do what the
reviewer read:

```json
{"limits": {"qps": 1, "qps": 100}, "fail_mode": "closed", "fail_mode": "open"}
```

It runs at 100 qps with fail-open behaviour, and nothing anywhere warns you.
The same slip in a CI workflow (`timeout-minutes` twice), an MCP server
config, or a `.env` file (`DATABASE_URL` twice) ships a config nobody
approved.

`last-key-wins` scans the file as text, reports every shadowed key with both
line numbers, and exits `1` when it finds one, so it can gate CI. Values are
masked by default, so it is safe to run on files that contain secrets.

Zero dependencies. Python 3.9+ standard library only. No network.

## Quickstart (60 seconds)

```bash
git clone https://github.com/mashalhadi-dev/last-key-wins
cd last-key-wins
python3 last_key_wins.py --show-values examples/sample.json examples/workflow.yml examples/sample.env
```

Actual output:

```text
examples/sample.json:1: duplicate key 'qps' at $.limits.qps — first set on line 1 (1), silently overwritten on line 1 (100); the last value wins
examples/sample.json:1: duplicate key 'fail_mode' at $.fail_mode — first set on line 1 ("closed"), silently overwritten on line 1 ("open"); the last value wins
examples/workflow.yml:12: duplicate key 'timeout-minutes' at $.jobs.test.timeout-minutes — first set on line 6 (10), silently overwritten on line 12 (60); the last value wins
examples/sample.env:5: duplicate key 'DB_POOL_SIZE' at DB_POOL_SIZE — first set on line 3 (10), silently overwritten on line 5 (50); the last value wins
23 keys checked, 4 duplicate(s) found
```

Exit code is `1`. A clean file exits `0`:

```bash
$ python3 last_key_wins.py examples/clean.json
5 keys checked, 0 duplicate(s) found
```

## Usage

```bash
python3 last_key_wins.py config.json .github/workflows/ci.yml .env
python3 last_key_wins.py --json data.jsonl          # machine-readable
python3 last_key_wins.py --show-values config.yaml  # values are masked by default
python3 last_key_wins.py --urdu .env                # Roman Urdu summary
cat config.json | python3 last_key_wins.py --format json -
```

Formats are detected by extension (`.json`, `.jsonl`/`.ndjson`,
`.yaml`/`.yml`, `.env` and `.env.*`); `--format` overrides it.

Exit codes: `0` clean, `1` duplicates found, `2` unreadable or invalid file.

### In CI

```yaml
- name: No shadowed config keys
  run: python3 last_key_wins.py config.json .github/workflows/ci.yml .env.example
```

## What it checks

- **JSON / JSONL** — duplicate keys in any object, at any depth, including
  objects inside arrays. The document is validated with the standard parser
  first, then scanned as text so positions and shadowed values survive.
- **YAML** — duplicate keys in block mappings at any nesting level, inside
  sequence items (each item is its own scope), and in one-line flow mappings
  (`{qps: 1, qps: 100}`). Block scalar contents (`|`, `>`) are not scanned,
  merge keys (`<<`) are not treated as definitions, and each document in a
  multi-document file is checked separately.
- **.env** — repeated assignments, including `export KEY=...`. Multi-line
  quoted values are consumed whole, so lines inside them are never mistaken
  for assignments.

The same key in *different* mappings is fine and is not reported.

## Limitations (stated plainly)

- The YAML checker covers the block-mapping subset used by CI workflows,
  Docker Compose, Kubernetes manifests and app config. It is not a full YAML
  parser: anchors/aliases are not resolved, explicit `? key` syntax and
  multi-line flow mappings are not scanned, and tabs for indentation are not
  supported (YAML forbids them anyway).
- It reports duplicates; it does not decide which value you meant. That part
  is yours.

## Tests and benchmark

```bash
python3 -m unittest discover -s tests -v
```

```text
Ran 27 tests in 0.584s

OK
```

Benchmark (synthetic JSONL, 2,000 records × 10 keys, a planted duplicate in
every 100th record):

```text
20020 keys checked, 20 duplicate(s) found in 0.26s, exit=1
```

## Roman Urdu

JSON, YAML aur .env parsers ek hi key do dafa likhi ho to khamoshi se aakhri
value rakh lete hain — pehli value kahin gum ho jati hai aur koi warning bhi
nahi aati. Ye tool file ko scan karke har duplicate key dono line numbers ke
saath batata hai, taake CI mein ye ghalti pakri jaye. Values default mein
chhupai jati hain, is liye secrets wali file par bhi chalana mehfooz hai.

## License

MIT
