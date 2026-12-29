# VIGIL-169 completion report

Fixes F2iLLC/vigil#169 (P2) and closes the test gaps in F2iLLC/vigil#168 (P3).

Commits (on `dispatch`):
- `d715fec` test(reviewer): VIGIL-169 bounded-work cases for quote-after-group and #168 cost drivers
- `553d3a5` fix(reviewer): #169 bound brace-scan work across string states
- this report

## What changed

### `src/vigil/reviewer.py`: brace-scan bookkeeping only
`_scan_braces(text, start)` now makes **one backward pass** over `text[start:]` and
returns, for **every** `{` at index >= `start`, the result a fresh string-aware scan from
that brace would return (close index or -1). `_matching_brace` and the `matches` cache in
`_parse_json_response` work as before. The first brace that fails to decode fills the
cache. Every later brace has a higher index, so it is already in the cache and is never
scanned again. I updated the docstrings and the comment above the scan loop (cites #169).
`_VERDICT_WORD`, `_PROSE_WORD`, `_OBJECT_START`, `_OBJECT_MARKER`, `_object_like_unclosed`
and the raise rules are unchanged.

### Why the scan is O(len)
The scanner's string state has three values: outside a string, inside one, and inside one
right after `\`. The state at `i+1` depends only on (state at `i`, `text[i]`). Depth only
affects when the scan stops. Let `F(i, s)` be the first `}` that takes a scan in state `s`
at `i` below its starting depth (-1 if none). Then:
- out, `}`: `i`
- out, `{`: `k = F(i+1,out)`; `F = -1 if k == -1 else F(k+1, out)`. The brace's match is `k`.
- out, `"`: `F(i+1, in)`; out, other: `F(i+1, out)`
- in, `"`: `F(i+1, out)`; in, `\`: `F(i+1, esc)`; in, other: `F(i+1, in)`
- esc: `F(i+1, in)`

Every reference points to a larger index, so a right-to-left pass computes all `3·len`
values in O(1) each. It needs one array for "out" (because of the `k+1` jump) and two rolling
values for the other states. A fresh scan from the `{` at `p` is outside a string at `p+1`.
So its answer is `F(p+1, out)` whatever string state any other scan saw `p` in. That
removes the #169 rescan, where a brace was cached only if a scan saw it outside a string.
The total is one pass over the text per parse, with no cap, timeout or early raise.

### `tests/test_json_parse_performance.py`
- 1a: `_quote_after_group_shape(n)` = `'{w {x} \\" ' * n + TAIL` added to
  `test_brace_scan_work_is_linear`. Also added `test_quote_after_group_shape_still_returns_verdict`.
- 1b: `_QUOTE_AFTER_GROUP` units are in `_gen_one`, each repeated 1-4 times: `{w {x} \" `,
  `{w {x} " `, `{w {x}"` and `{a {b} \" {c} " `. The seeded RNG keeps the corpus
  deterministic, and `test_corpus_exercises_both_outcomes_and_both_errors` still passes.
  That test only needed `[:2]` to unpack the longer tuple.
- 1c: `_outcome` returns `("err", msg, pos, lineno, colno)`. All differential tests pass on
  **main** (before the fix) and at head, so #167 shipped no position change.
- 1d: `test_raw_decode_calls_do_not_grow` and the anti-case
  `test_raw_decode_bound_rejects_missing_object_start_guard`. The anti-case monkeypatches
  `reviewer._OBJECT_START` to `re.compile("")` inside the test.
- 1e: `test_prose_heuristic_reads_are_linear` sums `span_end - pos` per
  `_object_like_unclosed` call. Its anti-case `test_prose_read_bound_rejects_suffix_copy`
  measures a variant that copies `text[pos+1:]`.
- 1f: `_linear_violation(work, shape)` is the single shared bound: growth <= 2.2x+200, and
  <= 3 passes. `test_linear_bound_rejects_base_parser` asserts that it rejects `_work_base`
  on `_measured_shape`.
- `_work_new` now counts `len(t) - start` per `_scan_braces` call, because the new scan
  always reads the whole suffix. The old count (`end - start + 1`) would undercount the new
  implementation. This makes the bound conservative and honest.

## Evidence

**1a failing before the fix** (tests at d715fec, reviewer.py from main):
```
E       AssertionError: assert 'superlinear growth: 816400 -> 3232800' is None
FAILED tests/test_json_parse_performance.py::test_brace_scan_work_is_linear[_quote_after_group_shape]
1 failed, 16 passed in 4.80s
```
**After the fix:** `17 passed` in that file. Work at n=800 is `len - first_brace`: measured
8831 for len 8836, mixed 42432 for 42436, and quote-after-group 8036 for 8036.

**Anti-cases** (each test asserts that the bound fails):
- 1d raw_decode calls on `_measured_shape(200)` and `(2000)`: guarded **2 / 2**. That is
  `json.loads` plus the TAIL decode, so constant. With the `_OBJECT_START` guard removed:
  **202 / 2002**, which is rejected.
- 1e prose reads: in place, `_linear_violation` returns None. The copying variant is rejected
  with `superlinear growth: 894200 -> 3548400`.
- 1f base parser: `superlinear growth: 894600 -> 3549200`, which is rejected.

**Timing.** `_parse_json_response` on the #169 shape, 17,600 units = 176,036 chars:
- before (main): **78.49 s**
- after: **0.05 s**

## Full suite
- In the container: `16 failed, 1203 passed, 1 skipped`. All 16 failures are in
  `tests/test_release_tooling.py`. The same 16 fail on the untouched base (`git stash`ed
  changes: `16 failed, 9 passed, 1 skipped`), so the container's `GIT_DIR`/`GIT_WORK_TREE`
  cause them.
- `env -u GIT_DIR -u GIT_WORK_TREE .venv/bin/python -m pytest -q -p no:cacheprovider`:
  **`1218 passed, 2 skipped in 6.84s`**

Out of scope and untouched: the residual input `{verdict REJECT {...}` (#152 owner decision).
It is still compared only as new == base.
