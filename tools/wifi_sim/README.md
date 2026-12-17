# AX210 driver differential tests

Run from the repository root with Python 3.9+, Git and Apple clang++. Only compare trusted revisions. The runner executes code from both trees including portions of Python fixtures. Temporary directories isolate builds from the checkout, without a security sandbox. No network or root privileges are needed after setup.

## Daily workflow

```sh
# HEAD against working files, including untracked nonignored sources
python3 -B tools/wifi_sim/run.py
# Reproduce the scan change with immutable inputs
python3 -B tools/wifi_sim/run.py --base fe3d734 --candidate a21d94b
# Complementary repository host suite
python3 tools/test_awdl.py
```

For native emulation, install Unicorn once. The current profile is x86_64 macOS build 25G342 only. Run in a new output directory each time.

```sh
python3 -m venv build/wifi_sim/venv
build/wifi_sim/venv/bin/python -m pip install --only-binary=:all: unicorn==2.1.4
build/wifi_sim/venv/bin/python -B tools/wifi_sim/run.py --live \
  --base fe3d734 --candidate a21d94b --seed 210 --cases 4096 \
  --out build/wifi_sim/example
python3 -B tools/wifi_sim/selftest.py build/wifi_sim/example
```

The example returns 1 for scan differences. Selftest copies the results to a temporary directory and checks identical inputs, a deliberate one-byte error, strict gating and truncation detection.

* Exit 0 means no new failed check relative to the baseline. Both versions may have known gaps. Use a pinned known-good baseline in CI.
* Exit 1 means a passing case became a failure. Add `--strict` to reject any failed probe, including diagnostic hypotheses. Add `--fail-on-change` to reject any recorded row change, including improvements and changes within an already failing case.
* Exit 2 means incomplete evaluation. Inspect the stage log for missing tools, unsupported native build, source/fixture drift, compiler errors or sanitizer findings. Do not run with Python optimization.
* Default output is a unique directory under `build/wifi_sim`. Read `summary.txt`, then `report.json` for zero-based changed row indices and failed/new/fixed keys. Raw base and candidate JSON includes the actual byte strings. The manifest records source hashes, revisions, tool versions and seeds. For WORKTREE, preserve a commit yourself for historical replay. Concurrent edits can affect the snapshot.
* To reproduce a dynamic failure at index N, run the same commits, Python version and seed with at least N+1 cases. Earlier windows affect state. Compare `inputs.json` and the corresponding rows in `*-dynamic.json`. Input order is EAW, following, channel, opening delay in microseconds, closing delay in microseconds and address suffix.

## What runs

The host side compiles selected production functions and branches with ASan/UBSan, using test doubles for callbacks, clocks and firmware. The BA harness uses a shared ba.cpp.in fixture derived from iwx_ba_tid at a21d94b for both revisions. WCL uses each revision's wcl_deauth_disassoc fixture. Review fixture changes before interpreting deltas. The extractor depends on current function names and formatting. Keep it and the doubles in sync when changing signatures. Baselines should expose the same interfaces as fe3d734 or a21d94b.

| Probe | Reference and scope |
| --- | --- |
| AWDL 41 | Fixed corpus and optional generated schedules. Native encoder bytes 0–23 including role at 4–7. Native channel translation calls are skipped. Bytes 24–35 are checked separately against a host plan model in live mode. |
| AWDL 43 | All 40 bytes using synthetic beacon counts. Live mode also checks duplicate opens, early closes, duplicate closes, timestamp wrap and next timer delay. Native side encodes events independently, without running Apple's scheduler. |
| WCL | Eight successive up/down callbacks in all 256 combinations, starting with a pending join and held beacon. Link, first beacon and join completion are checked for repeats. Live mode passes emitted messages through the selected native receiver branch. Link-up alone must not authorize a key. The optional callbacks suite checks the actual authorization method. |
| PSK and AWDL 42 | Native-only encoder/receiver consistency and length boundaries. No equivalent full candidate PSK or extension path is assumed. |
| BA | Eight TIDs with normal stop, lock failure, flush timeout, disable timeout, ADD_STA refusal, hardware error, generation change and refused, absent or truncated disable responses. Holding and quarantining a ring is a conservative review criterion. Actual DMA ownership is outside the model. |
| Scan | Replacement scan with old completion after or during abort, timeout, generation change, cancellation, shutdown or I/O failure. Synthetic completions enter the production UMAC completion branch with valid packet lengths and simulated old/new UIDs 1/2. The error path stops at the task exit label. Firmware ordering, actual UID assignment and subsequent retry handling require separate validation. A baseline lacking preemption may pass a no-submit check trivially. |
| TX | Compare 256 counter rows. DIRECT_DONE and POSTPONE are diagnostic consistency checks. |

Offline mode uses reference.json and a small receiver model. Live mode reads the local BootKernelExtensions.kc, verifies build, function addresses, sizes and digest prefixes, then runs selected instructions in user-space Unicorn with synthetic registers and memory. It also verifies the fixed reference before generated cases. No Apple binaries are distributed. A new OS profile requires independent review of branch boundaries, object layouts, skipped helpers and reference data.

This suite cannot establish end-to-end DHCP, IPv6, radio coexistence, firmware recovery or Sidecar performance. Validate those on hardware with the loaded driver UUID recorded and traffic explicitly bound to Wi-Fi.

## Cross-callback regressions

Run `python3 -B tests/wifi_interleavings.py` for the standalone suite. It is
also the last step of `python3 tools/test_awdl.py`. A failed behavior check is
reported by name and returns 1 after all families run. Build, extraction and
sanitizer errors stop execution. There are no expected-failure exemptions.

Use `--interleavings` to add these checks to a comparison. Both revisions need
the R-B interfaces (48d3d9b or compatible). The runner uses the same local
fixture definitions and case files on both sides, extracting production
functions from each tree. Use an isolated worktree if editing the fixtures
while running. The older compatibility examples above omit this option.

```sh
build/wifi_sim/venv/bin/python -B tools/wifi_sim/run.py \
  --base 48d3d9b --candidate WORKTREE --live --interleavings --cases 4096 --strict
```

Compare base-cases.json and candidate-cases.json. Each row records family,
scenario and boolean verdict. The callbacks groups in report.json identify
failed, newly failing and fixed cases. A default exit of 0 can still include
failures shared by both revisions. Use --strict for release checks.

| Family | Checks | Scope |
| --- | ---: | --- |
| scan | 32 | Directed (D) and broadcast (B) combinations, leave, replacement, abort timing, late and duplicate UIDs, autonomous scan handoff to active (A) or passive (P), EBUSY versus EIO injection at the scan submission boundary |
| rx | 8 | M4 implicit confirmation and AWDL scheduling after simulated hardware or software decryption of unicast and multicast data |
| key | 24 | Four GTK indices, PTK/GTK order, device reset, disconnect and immediate return to AUTH during the first firmware command |
| awdl | 6 | Delayed listener start after M4 ACK with a valid port, revoked authorization, disconnect, reset, shutdown or hardware error |
| link | 100 | Production authorization callback with duplicate/rekey inputs and the production HT rate branch for MCS 0–23, 20/40 MHz and both guard intervals |

The legacy scan case tests WCL without the preemption capability. It does not
run the legacy HAL. The scan error mock injects a return code, so it cannot
prove a firmware UID collision occurs on hardware. The RX fixture counts
requests to schedule AWDL work. It does not run a live peer or measure RF
timing. Authorization tests exercise the callback independently of the
producer. The rate test derives the expected row from the production table's
MCS mask and guard interval metadata.

## Optional macOS hardware check

Run `python3 tools/wifi_sim/hardware.py en2 --count 30` on a dual-stack network
where both local routers answer ICMP. Select the actual Wi-Fi interface.
The command reads the current DHCP ACK and loaded driver identity, sends
interface-bound IPv4 and scoped link-local IPv6 pings, and records awdl0 byte
deltas. It does not change network settings or request a new lease. Missing
gateways, packet loss or no matching cached ACK fail the check. Add
`--require-awdl` during a wireless Sidecar session to require traffic in
both directions. Other services also use awdl0, so verify display continuity
separately. Hardware checks never run automatically in the host suite.
