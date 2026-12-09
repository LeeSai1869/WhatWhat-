# BTC Miner

An offline proof-of-work experiment for comparing a layered header search with a
sequential nonce sweep. It uses Python 3.10+ and the standard library.

```sh
python3 miner.py --verify-genesis
python3 miner.py --attempts 100000 --seed 0
python3 miner.py --attempts 100000 --seed 1
```

Each strategy receives the same hash budget. The layered analyzer probes version,
timestamp, and Merkle root in that order using nonce zero. Each stage holds the
other fields fixed, keeps the lowest hash, and counts every new probe toward the
budget. The final sweep starts at nonce one. Both strategies print hits, timing,
throughput, and the lowest hash with its serialized header. Run several seeds
to compare the strategies across jobs.

## Memory and stitchers

- **Permanent memory** loads an optional local policy file with one transaction
  ID per line in normal Bitcoin display order. Supply it with
  `--exclude-file exclusions.txt`. Blank lines and comments starting with
  `#` are allowed. Use this list for deliberate exclusions.
- **Current memory** holds a single job's parent, target, header, and cached
  coinbase Merkle path. The selector excludes the job's confirmed transactions
  before building that path. Chain-derived exclusions belong to the current job
  because reorganizations can make transactions eligible again.
- **Temporary memory** holds the probe summaries, counters, and lowest hash.
  Nonces are generated as needed. The header stitcher reuses the SHA-256 state
  for the first 64 bytes during a sweep. The Merkle stitcher reuses the cached
  sibling hashes whenever the synthetic coinbase changes.

The search uses synthetic transaction IDs, header choices, and an easy target.
The genesis check verifies serialization, hashing and target comparison using
a real header. The app runs locally without a node or pool connection, and
does not build transaction bodies or submit blocks.

## Candidate preflight

The analyzer checks the selected parent, required `nBits`, allowed versions,
timestamp window, and root derived for the candidate's synthetic body before
hashing any probe. It counts duplicate probes by complete header, including
the fixed probe nonce. Sweep nonces are unique by construction and generated
on demand.

The demo deliberately includes seven invalid or duplicate proposals to show
the rejection counts. These use zero header hash attempts. Above-target hashes
are reported separately and count toward the hash budget. The version set and
time bounds are synthetic job settings. Full transaction and block validation
would require Bitcoin Core and a real chain context.

## Benchmark multiple jobs

```sh
python3 miner.py --jobs 100 --attempts 100000 --seed 0
```

Each seed gives both strategies the same synthetic parent, initial header,
and target. The table reports the first qualifying attempt for each strategy,
counting all hashed probes. Every strategy still runs its full budget so the
comparison uses the same cap. The summary counts paired wins and ties and
reports the mean attempts to first hit or budget, counting a miss at the cap.
These jobs are independent and represent different synthetic parents.

## Shared nonce batches on historical mainnet headers

```sh
python3 miner.py --mainnet-batch --attempts 1000000 --batch-size 4096
```

This verifies the published hashes and proof of work for mainnet blocks 0 and
1, then benchmarks the same nonce range on both historical header prefixes.
Both paths cache each prefix's SHA-256 state. The batched path encodes each
nonce once and shares those bytes across the prefixes. Timing includes nonce
encoding and hashing, and reports the median of five runs for each path. The
benchmark uses one CPU process and replays historical headers locally.

## Mac launcher and Bitcoin Core regtest

Double-click **BTC Miner.app** in Finder to open the Terminal menu. Keep the
app inside the checkout so it can find the Python scripts. Python 3.10+ is
required. The historical benchmark and genesis check run offline.

The regtest menu option expects Bitcoin Core's `bitcoin-cli` on your PATH
and a local regtest node. If you have the Bitcoin Core
command-line tools installed, start the node in one terminal:

```sh
bitcoind -regtest -server -listen=0
```

Then select option 2 in the app or run the following in the checkout:

```sh
python3 regtest.py --blocks 3
```

To receive the test rewards in your wallet, generate an address and paste it
into the prompt in option 2, or pass it on the command line:

```sh
address=$(bitcoin-cli -regtest -rpcwallet=btc-miner-test getnewaddress)
python3 regtest.py --blocks 3 --payout-address="$address"
bitcoin-cli -regtest -rpcwallet=btc-miner-test getbalances
```

Bitcoin Core validates the address before the app mines any blocks. New
wallet rewards appear under `mine.immature` before they mature. Leaving the
launcher prompt blank uses the default test output.

Use `--bitcoin-cli /path/to/bitcoin-cli` or `--datadir /path/to/data` if
needed. The script reads Bitcoin Core's current template and keeps its
transaction order and fees. It builds the header Merkle root from transaction
IDs, verifies the template's SegWit commitment using witness transaction IDs,
and reuses matching Merkle pairs in a bounded cache. It hashes nonce batches
until it finds a valid candidate, submits it,
and confirms the accepted block hash at the expected height. It requires
the node to report `regtest` before submitting any blocks.

## Test nonce search order

```sh
python3 miner.py --nonce-order --jobs 100 --attempts 100000
```

Both strategies share the same layered header selection and ten evenly spaced
nonce probes on that selected header. Each budget includes those common hashes.
The sequential strategy starts from the lowest unused nonce. The up/down
strategy alternates on either side of the best nonce probe, skipping any
previously checked values. Both use the same synthetic difficulty. The
throughput figures include each strategy's share of the preparation time
(the full common setup time is charged to each).

## Native multi-core benchmark

```sh
python3 native_bench.py --attempts 1000000 --workers 4
```

The benchmark builds its C worker in a temporary directory. It uses Apple's
CommonCrypto on macOS (requires Xcode Command Line Tools) and OpenSSL on
Linux (requires a C compiler and OpenSSL development headers). It compares
every digest against Python and times the same selected batches with Python,
one native worker, and multiple native workers. All three produce the
complete digests. The selector deliberately receives overlapping ranges and
skips the duplicate work only when the full 76-byte header prefixes match.
This benchmark uses historical headers and does not submit blocks.

## Probe-ranked batches and exclusion scopes

```sh
python3 batch_bench.py --jobs 100 --attempts 100000
```

Range order and probe-ranked order share the finalized header, the same probe
from every eligible range, and the same total hash budget, including probes.
The best probe moves its batch to the front in the ranked run. A weak probe
does not permanently exclude its batch. Overlapping batch requests and already
hashed probe nonces are skipped within each run.

Use `--batch-dir` to load separate JSON files with half-open ranges, for example
`{"start": 0, "stop": 4096}`. Each file describes a range of nonce counters.
Without a directory the benchmark uses 32 built-in ranges.

Core memory loads the existing `--exclude-file` for deliberate persistent
transaction exclusions. Fixed memory comes from the current job, including its
single required nBits, allowed versions, and timestamp bounds. For synthetic
jobs, `--parent-exclusions` also accepts a JSON list of
`{"parent": "64-hex parent hash", "txid": "64-hex transaction ID"}` tags. Those
tags apply only when the job matches the parent, before the Merkle stitcher
runs. Transaction and parent IDs use Bitcoin display order. Bitcoin Core
remains the source of chain eligibility for live templates. This benchmark
keeps work tracking in memory for each comparison.

Optionally supply `--completed-ranges` with a JSON list of
`{"prefix": "76-byte serialized header prefix in hex", "start": 1, "stop": 4096}`
records. The planner skips these ranges only for an exact prefix match.
Nonce zero is reserved for the layered analyzer. Supply enough remaining
candidates for the chosen budget. The benchmark does not write a durable
checkpoint or coordinate workers across machines.

## Shared suffix and previous-nonce experiments

```sh
python3 suffix_bench.py
python3 regtest.py --compare-starts --blocks 40
```

The suffix benchmark uses four distinct prefixes with identical suffix inputs,
checks both schedule modes against Python, and compares them with the existing
native worker. It uses a portable SHA-256 compression implementation to expose
the message schedule and keeps the existing worker as the default.

The live regtest comparison gives each search the same Bitcoin Core template
and attempt cap. One starts at zero and the other starts at the parent block's
winning nonce. It submits the zero-start candidate when available to keep the
chain progression tied to that baseline. The test demonstrates live template
and submission behavior at regtest difficulty.

### Reuse prewritten nonce bytes

```sh
python3 native_bench.py --attempts 1000000 --workers 4 --packed-nonces
python3 native_bench.py --attempts 1000000 --workers 4 --nonce-file /tmp/btc-nonces-1000000.bin
```

The first command builds a reusable four-byte-per-nonce buffer in memory.
The second creates the specified file if absent and reads it on later runs.
Use a separate named file for each attempt count. Both historical header jobs
share the buffer and each worker gets a pointer into it. The benchmark reports
buffer preparation separately from hashing and compares every digest with
Python. Both paths prepare each header prefix, including its required nBits,
before hashing.

## Parent and coinbase preparation benchmark

```sh
python3 prepare_bench.py
```

Compare rebuilding the Merkle path for every coinbase, caching it once per
parent, and sharing it across parents when the ordered transaction IDs match.
The shared mode also pre-encodes the fixed header fields per parent. Every
timed preparation run starts with an empty cache and produces byte-for-byte
identical headers. The benchmark measures hashing separately using the native
worker and reports the sum of the two medians as an estimate of total time.
The transaction lists and parent changes are synthetic; input fixture
generation and validation of transaction eligibility are outside the timer.

For partially overlapping lists, run:

```sh
python3 prepare_bench.py --changed-txids 64
```

Each synthetic parent replaces 64 evenly spaced transaction IDs in the same
base list. No two complete lists match. An additional mode caches Merkle
branches by their ordered pair of child hashes and reports hits and misses.
Changing transaction order or alignment can reduce the cache hit rate.
All modes use the same version and nBits and the same nonce sweep. The shared
modes pre-encode fixed header fields before assembling each candidate prefix.

## Live regtest filter exercise

Use a disposable Bitcoin Core regtest node on a separate port. In one terminal,
create a fresh data directory and start the node:

```sh
filter_data=$(mktemp -d)
printf '%s\n' "$filter_data"
bitcoind -regtest -server -listen=0 -rpcport=19443 -datadir="$filter_data"
```

In a second terminal, run the exercise from the checkout with the printed
directory:

```sh
python3 filter_regtest.py --datadir /path/to/printed/directory --rpc-port 19443
```

The exercise requires height zero. It creates a disposable wallet, funds it,
and confirms a test transaction while native hashing has an old-tip batch
wave dispatched and more batches queued. It checks the next template for
transaction eligibility, discards the old queue, and dispatches fresh work.
Reported late work is the size of any old batch that completes after the tip
is observed; it is an upper bound on its hashes computed after that point.
The fresh-dispatch interval includes the RPCs used to set up the fixture.
The worker only hashes headers in this exercise. Bitcoin Core generates the
fixture blocks. Stop the disposable node with Control-C when done.

## Replay historical mainnet difficulty

Download the pinned NIP-333 raw header archive and verify its checksum. Use
`shasum -a 256 -c` on macOS or `sha256sum -c` on Linux:

```sh
archive_dir=$(mktemp -d)
archive_url=https://raw.githubusercontent.com/nip-333/btc-archive/2e84ae2a9cae04a4a59295e8ab40de2f798ad5d9
curl -fsSL "$archive_url/btc.archive.bin" -o "$archive_dir/btc.archive.bin" &&
curl -fsSL "$archive_url/btc.archive.bin.sha256" -o "$archive_dir/btc.archive.bin.sha256" &&
(cd "$archive_dir" && shasum -a 256 -c btc.archive.bin.sha256) &&
python3 difficulty_replay.py "$archive_dir/btc.archive.bin"
```

Run from the checkout. The replay starts at mainnet genesis, verifies
parent links and proof of work, and recalculates each retarget from the
previous period's first and last timestamps and previous target. It checks
every header's nBits, summarizes its historical frequency, and checks
[Electrum's mainnet checkpoint](https://github.com/spesmilo/electrum/blob/master/electrum/chains/mainnet/checkpoints.json)
at height 927,359 if the archive reaches it. The archive contains headers
only. The replay uses mainnet difficulty rules.

The regtest miner selects the native worker when it compiles successfully and
falls back to Python otherwise. To choose explicitly:

```sh
python3 regtest.py --engine native --workers 4 --blocks 3
python3 regtest.py --engine python --blocks 3
```

Native workers receive disjoint ranges in bounded waves. The miner checks the
node's tip between waves at intervals and checks it again before submitting.
If the tip changes during a job, it discards the old work and requests a fresh
template. It reports switches and hashes performed on discarded jobs. The
previous-nonce comparison uses one worker for both starts so the attempt
counts are comparable.

### Sustained load on a live regtest node

With your regtest node running, run:

```sh
address=$(bitcoin-cli -regtest -rpcwallet=btc-miner-test getnewaddress) &&
python3 regtest.py --engine native --workers 4 --batch-size 32768 \
  --benchmark-seconds 30 --force-tip-every 10 --blocks 3 --payout-address "$address"
```

The first phase uses the regular miner's workers and live Bitcoin Core
templates. It uses a zero target so easy regtest hits do not end the
measurement early. With the forced-tip flag, Core generates fixture blocks
to a test output during the benchmark. The report includes fresh throughput
at the observed tip checks and an upper bound on hashes that may have run on
a superseded job since the last successful check. Tip-switch time is measured
from detection until the new job is prepared and checked. The second phase
uses the real regtest target and submits three blocks paying the wallet.

## Merkle-root selection and block timestamps

```sh
python3 merkle_bench.py --jobs 200
python3 difficulty_replay.py /path/to/btc.archive.bin --timestamps
```

The Merkle experiment keeps the parent, version, nBits, timestamp, and
ordered non-coinbase transactions fixed. It varies only the coinbase extra
nonce. Both arms pay for the same probes, then compare a predesignated root
with the best-scoring root on fresh nonces. A hit during the common probe
phase is reported separately from the held-out result.

The timestamp audit checks that each header's Unix timestamp exceeds the
median of up to 11 preceding block timestamps. It also counts timestamps
that are equal to or below their immediate parent's. The archive has no
block receipt times, so it cannot replay the node's future-time check.
The regtest miner uses the node template's curtime and checks its mintime
before hashing.

## Audit historical block combinations

```sh
python3 body_audit.py --start 1 --end 3 --output regtest-body-audit.jsonl
```

Select heights already on your regtest node. The audit recomputes each Merkle
root from the ordered transaction IDs, reconstructs and checks each block
header, and counts repeated fields. Its body ID identifies the ordered list of
transaction IDs, including the coinbase. The optional export records that ID,
the root, and the accepted block and parent hashes. It does not record witness
bytes or create a global exclusion list. A different parent gives a different
candidate header even if a field or the body commitment matches an earlier job.
The miner checks template transaction IDs for duplicates before Merkle work.

### Tune the worker count and batch size

Use a running regtest node and run the tests one at a time to avoid competing
for CPU. This sweep measures live templates without submitting blocks or
forcing tip changes:

```sh
for workers in 1 2 4; do
  for batch in 8192 32768 131072; do
    printf '\nWorkers %s, nonces per worker batch %s\n' "$workers" "$batch"
    python3 regtest.py --engine native --workers "$workers" --batch-size "$batch" \
      --benchmark-seconds 10 --benchmark-only || break 2
  done
done
```

Compare the fresh hashes per second across settings. To check responsiveness
on a disposable node, add `--force-tip-every 3`. It generates fixture blocks
while measuring, even in benchmark-only mode. To isolate the coinbase path
cache without sharing anything across parents, run:

```sh
python3 prepare_bench.py --parents 1 --coinbases 128 --transactions 4095
```

## Persist prepared Merkle paths

```sh
python3 merkle_cache_bench.py
python3 regtest.py --merkle-cache "$HOME/btc-miner-merkle.sqlite3" --blocks 3
```

The optional local cache keys each path by the ordered non-coinbase IDs and
keeps the latest 512 inserted paths. The same path can be reused after a
restart and for different coinbases. Witness paths use the ordered witness
IDs. The miner still uses the current Bitcoin Core template for eligibility.
A cache entry with a damaged checksum is rebuilt from the template.

Template preparation first checks that the parent is still active, then
checks the fixed header fields and transaction identifiers before looking up
or building Merkle paths. The finished header prefix is shared by workers;
nonce ranges stream in bounded batches so queued work can be dropped when
the tip changes.

## Resume nonce searches with a local work log

```sh
python3 regtest.py --work-log "$HOME/btc-miner-work.sqlite3" --blocks 3
```

The optional log leases disjoint nonce ranges per exact 76-byte header prefix.
Workers record only the portion they actually searched. Completed ranges are
merged when they touch, and a winning nonce is saved with its completion so
the miner can recover it before submission. Interrupted leases can be
reassigned after 60 seconds. The log is intended for local SQLite storage.
A refreshed template whose parent, timestamp, or other header bytes differ
gets a separate range history. Benchmarks keep their search work out of the
log.

### Measure work-log overhead

With your regtest node running on a steady tip:

```sh
python3 regtest.py --engine native --workers 4 --batch-size 32768 \
  --benchmark-seconds 15 --benchmark-only --compare-work-log
```

This runs two measurements of the specified duration with the same engine,
worker count and batch size. The second saves completed work in a fresh
temporary SQLite database and verifies its recorded count. Both runs use
the benchmark's zero target. They do not submit blocks or touch your
persistent work log. The reported throughput change uses hashes verified
against the observed tip and is specific to your hardware and filesystem.

### Compact checkpoints for one miner process

```sh
python3 regtest.py --checkpoint-log "$HOME/btc-miner-checkpoint.sqlite3" --blocks 3
```

A compact checkpoint keeps one row per exact header prefix. The row stores the
next untested nonce, the last save time, and a winning nonce when found. The
miner assigns disjoint ranges in each wave and saves every 32 completed
waves, plus when it finishes or finds a winner. An abrupt stop may repeat
up to 32 waves. At four workers and 32,768 nonces per worker that is at most
4,194,304 nonces. One miner process can hold the file at a time. For multiple
processes sharing assignments, use the lease-based work log instead.

To measure both logs against the baseline, add `--compare-compact` to the
work-log benchmark. All three measurements use temporary files.

## Report time to the first candidate and block

```sh
python3 regtest.py --engine native --workers 4 --batch-size 32768 \
  --blocks 40 --report-odds
```

The report separates time to prepare the first accepted job, time to return
its qualifying result, and time to Bitcoin Core acceptance. Counts include
the parallel batches that finished by the time the result was returned.
The theoretical per-hash probability comes from the target in the template.

To estimate proof-of-work odds at a different target using a measured hash
rate, use a known nBits value or the last header in a downloaded archive:

```sh
python3 mining_odds.py --archive /path/to/btc.archive.bin --hash-rate 47690470
```

An archive supplies a historical target. The estimate assumes a constant
target and rate and does not require a node or submit blocks.

## Compare CPU and Metal GPU throughput on a Mac

```sh
python3 gpu_bench.py --attempts 1000000 --workers 4 --batch-size 32768
```

This requires macOS, a Metal GPU, and Apple's Command Line Tools with Swift.
Both engines receive the same two historical header prefixes and the same
nonce ranges. The benchmark checks every digest for equality before printing
rates. GPU timing includes command dispatch and completion, while compilation
and the final file comparison are outside the timer. It measures local work
without a node or pool connection. For a portable arithmetic check on a host
with a C++ compiler, run `python3 gpu_bench.py --verify-kernel`.

## Metal and hybrid regtest mining

```sh
python3 regtest.py --engine metal --blocks 3 --report-odds
python3 regtest.py --engine hybrid --workers 4 --batch-size 32768 --blocks 3 --report-odds
```

On macOS, Metal uses a persistent GPU process. It checks the target on the
device and returns only the earliest qualifying offset in each dispatch.
The CPU rehashes the candidate before submission. Hybrid mode adds CPU workers
on disjoint nonce ranges within the same wave. Both modes keep the existing
template and tip checks. GPU work is counted for the entire dispatch because
all its threads run even when a candidate qualifies.

To compare fresh throughput and switch latency on a disposable regtest node,
add `--benchmark-seconds 15 --force-tip-every 5 --benchmark-only` to either
command. It generates fixture blocks to change the tip, then prints fresh
throughput and switch timing. Remove `--report-odds` for benchmark-only runs.
`--gpu-batch-size` controls the size of a GPU dispatch, independently of the
CPU batch size. Compact checkpoints are supported; the multi-process range
lease mode applies to CPU searches.

## Compare ranked versions and timestamps

```sh
python3 version_bench.py --jobs 400 --show-rows
```

Two versions each have three timestamp choices. The test shares one probe
phase, then sweeps fresh nonce ranges in fixed order or probe-ranked order,
finishing the three choices under each version before moving on. It reports
attempts to the first qualifying result, elapsed time, and a coverage row
for each prefix in the first job. A capped miss counts at the cap.

Add `--regtest --jobs 24` to use live Bitcoin Core regtest templates and
submit an accepted block per job. This creates local test blocks paying the
default test output. The default experiment target is harder than regtest
consensus so both strategies have room to run. If neither finds a qualifying
result within the experiment budget, a consensus-target block advances the
test chain. Use `--target-bits 0` to use the actual regtest target, where the
common probes will usually find a winner before version ranking begins.

## Test one-field-at-a-time header selection

```sh
python3 coordinate_bench.py --jobs 4000
python3 coordinate_bench.py --jobs 4000 --seed 4000
```

Each synthetic job fixes the parent and nBits. Starting from the original
header at nonce zero, the selector tries one change to version, timestamp,
and Merkle root in that order. It keeps a change only when it lowers the
hash and repeats until a pass makes no improvement. Probe results are
reused if the selector returns to a header it already checked.

The fixed baseline and selected header then get the same fresh nonce range,
starting at one. Both arms are charged for the same probes. Probe hits are
reported separately so the fresh hit rate measures whether the selection
predicts results on unseen nonces. This uses an experimental target and
synthetic templates.

## Solo proof-of-work replay

```sh
for engine in metal cpu hybrid; do
  python3 solo_sweep.py --engine "$engine" || break
done
```

Each engine scans all 4,294,967,296 nonce values against the same fixed
Bitcoin genesis header and its historical network target. The benchmark
checks each returned hash on the CPU and requires the published nonce when it
lies in the scanned range. It runs offline. Add `--height 1` for a second
historical header, or `--start` and `--count` for a shorter range.

The timer covers the scan after worker setup and self-checks. If a GPU batch
reports a hit, its remaining suffix is scanned again to find any additional
hits. The rate counts distinct nonces covered. Compare energy for the same
complete range using a wall power meter. To estimate the incremental energy,
subtract idle watts from average run watts, multiply by run seconds, and
divide by 3,600 for watt-hours. For sustained use, repeat the sweep after
the Mac has warmed up.

### Compare CPU stitching with GPU stitching

On a Mac with Metal, run both engines over the same historical header:

```sh
for engine in metal metal-stitched metal-stitched metal; do
  python3 solo_sweep.py --engine "$engine" || break
done
```

Both modes reuse the same SHA-256 midstate and sweep the same nonce range.
The stitched mode writes complete 80-byte headers into a reusable shared
buffer before each dispatch. The scan timer includes this preparation.
Compare the reported throughput and check that the qualifying nonces agree.
Reversing order on the second pair helps expose warm-up effects.

## Rehearse a queued tip switch

With Bitcoin Core running in regtest mode:

```sh
python3 queue_regtest.py --engine metal
```

This creates two local regtest blocks. It prepares four headers for one
template by changing the coinbase extra nonce. After finding a qualifying
result, it forces a tip change before submission, discards the result and
the three queued headers, and submits a candidate built on the replacement
tip. Use `--engine cpu` on Linux or pass `--datadir` and `--rpc-port` for a
separate regtest node.

## Live mainnet solo mining

Start Bitcoin Core in mainnet mode if it is not already running, then let it
sync. The solo runner requires a synced node that can serve
`getblocktemplate` and a mainnet receiving address you control.

```sh
bitcoind -chain=main -server -daemon
bitcoin-cli -chain=main getblockchaininfo
python3 live_solo.py --seconds 60 --payout-address YOUR_MAINNET_ADDRESS
```

The runner uses GPU-side nonce stitching on Metal, checks the current tip
during work and before submission, and verifies a qualifying header on the
CPU. It refreshes the template on a tip change, nonce-space exhaustion, or
after 30 seconds. Throughput counts dispatched work, including any work
completed before a tip change was observed. The time budget starts after
Metal initialization. Ctrl+C stops the session.

### Record low hashes during a live run

```sh
python3 live_solo.py --seconds 300 --payout-address YOUR_MAINNET_ADDRESS \
  --log "live-solo-$(date +%Y%m%d-%H%M%S).jsonl"
```

The JSONL file records the template fields, distinct nonce coverage, and
every diagnostic hash with at least 35 leading zero bits. These records
include the nonce and the ratio of the hash to the network target.
At 697 MH/s, expect about six diagnostic hits in five minutes on average.
A hit can be submitted only if it also meets the actual network target.
The GPU repeats the suffix of a batch after a diagnostic hit to catch any
later hits, so the reported coverage excludes this repeated work.

For a three-hour run, use `--seconds 10800 --report-seconds 300` with
`--log`. The JSONL file gets an `interval` event every five minutes with
the interval's distinct hashes, throughput, diagnostic hit count, best
logged hash, tip changes, and accepted blocks. A partial final interval is
written at shutdown along with the session summary. Read the interval
events from another terminal while the miner continues running:

```sh
grep '"event": "interval"' path-to-live-log.jsonl | tail -5
```

### Replay record-setting hashes in chronological order

```sh
python3 record_replay.py live-solo-20261208-102211.jsonl --nonces 1048576 --target-bits 19
```

At each new lowest logged hash, the replay fixes the version, parent, nBits,
and anchor nonce. It probes a timestamp one second later and an earlier
Merkle root from the same parent when available. When both are available,
it also probes their combination. It
compares the original and each variant on the same subsequent nonce
range, excluding the anchor. These are offline header probes using a
diagnostic target. This replay does not validate block bodies or submit work.

### Live four-field search experiment

Add `--adaptive` to a logged live run. When a normal GPU sweep sets a
diagnostic record for the current tip, the experiment uses its version,
timestamp, Merkle root and nonce as the starting point. It tests one
held field at a time and gives pairs shared across successive records
priority. Each phase tries up to 64 unique headers, within an overall
limit of 512 adaptive probes per trigger. Parent and nBits come from
the Bitcoin Core template.

Probes run on the CPU between GPU batches. The experiment also samples
an equally sized comparison group from the same candidate domain,
subject to the session deadline or a qualifying result. A logged
`adaptive_trial` includes the per-group work and minima, plus the held
fields and any record from each phase. Interval and session
`adaptive_hashes` counts include both groups. This small probe budget
tests operation and overhead during a regular mining session. It
provides limited statistical power for comparing rare hashes.

The analyzer shares its best record, pair observations, and per-pair
probe counts across templates that extend the same parent. Repeated
pairs can be tried first on that parent, with less-tested pairs taking
precedence when observation counts tie. A change of parent clears this
working history. The JSONL keeps the completed trials for review, and
each trial names its parent hash.

### Continuous GPU timestamp comparison

```sh
python3 live_solo.py --timestamp-compare --seconds 0 --report-seconds 600 \
  --payout-address YOUR_MAINNET_ADDRESS \
  --log "live-solo-timestamp-$(date +%Y%m%d-%H%M%S).jsonl"
```

The miner locks the timestamp of the lowest diagnostic hash in the first
batch with a hit on each parent. Once the two timestamps differ, each
pair holds the parent, version, nBits, Merkle root, and nonce range
constant. Both arms use the same GPU kernel. Dispatch order alternates.
The diagnostic cutoff defaults to 28 leading zero bits in this mode.
Candidates must still meet the Bitcoin network target before submission.

The JSONL records matched pairs, unpaired work, parent changes, and
interval summaries. Hits in the summary count matched work only. Reported
best ratios are cumulative. Use Ctrl+C to stop and write the final summary,
then pull and start a new log when testing a different build. A positive
`--seconds` value sets a fixed run length.

### Blind version-prefix replay

```sh
python3 version_prefix_replay.py live-solo-timestamp-batch7-20261208-210941.jsonl.gz \
  --height 979321 --after 1796757934
```

The offline replay starts with all 65,536 combinations of version bits
13–28. It groups candidates by the next hex digit and keeps the prefix
with the most diagnostic hits on equal work. Ties select the lowest
prefix. Each stage uses later recorded timestamps and their Merkle
roots, matching those inputs and nonce ranges across its candidates.
The replay compares the final version with the original template
version on another set of timestamps. The low 13 bits are fixed by
the search mask. This is a diagnostic benchmark over recorded headers.
