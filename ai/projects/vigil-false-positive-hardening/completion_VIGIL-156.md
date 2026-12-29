# VIGIL-156 completion report

Issues: Fixes F2iLLC/vigil#156, #154, #157. Refs #141, #147, #152.

## Commits
- `dca3a19b69acf6bb528143585ed5ae236479b6c2`: test(reviewer): differential oracle, anti-cases, bounded-work test
- `3cc0a5d8ef2c37c33d6f110ba002833e3578a456`: fix(reviewer): #156 parse unmatched braces in linear time (includes CHANGELOG)
- this report (separate commit)

## Design
The accept/raise rules are unchanged. Three costs that grew with each brace were removed:

1. **Brace matching (`_scan_braces` + cached `_matching_brace`).** A scan starts at a brace with
   `in_string=False` and uses a stack. It records, for every `{` it sees *outside a string*, the
   index of its matching close, or -1 if the brace is never closed. It stops when the start brace
   closes. **Why this matches the old code:** a fresh base scan from such a brace `q` also starts
   with `in_string=False`, and `escaped` only matters inside strings. So from `q` onward it walks
   the same `(in_string, escaped)` states as the cached scan, with depth offset by a constant.
   Both therefore find the same first close, and both find none if the brace never closes. A
   brace that no cached scan saw outside a string (it fell inside a string, for example after an
   odd `"` in prose) is a cache miss. It gets a fresh scan from itself, so the "string state can
   differ" case falls back to exactly what the base does. Cached entries are never wrong; they
   are only missing.
2. **Prose check (`_object_like_unclosed`).** The old code copied the suffix with
   `text[pos+1:].lstrip()`. The new code runs `_PROSE_WORD.match(text, pos+1)` (pattern
   `\s*word(\s*:)?`) and searches for markers and verdict words with `search(text, pos+1, nxt)`.
   This is equivalent for three reasons:
   - `\s` and `str.lstrip` use the same Unicode whitespace predicate.
   - The `word` pattern is greedy, so `(\s*:)?` tests the same text as the old `re.match(r"\s*:", ...)`.
   - At `pos+1` and at `endpos`, `\b` sees `{` or the end of the span. Both are non-word, which
     is the same result as slicing.
3. **raw_decode skip (`_decode_at`).** A JSON object needs `[ \t\n\r]*` followed by `"` or `}`
   after `{`. Without that, `raw_decode` must raise, so the call is skipped. This matters because
   every `JSONDecodeError` counts newlines up to its position, which is O(pos) per brace. That
   cost was the remaining quadratic term once the scan was cached. When `raw_decode` succeeds at
   a `{` it always returns a dict, so the accept order is unchanged.

The exception messages (`Truncated JSON object` / `No valid JSON object found`), the return
type, `_VERDICT_WORD` and fence stripping are unchanged. The comment block now says the scan is
single-pass, and per #154/#157 it calls `"` `'` `,` `[` `]` "object-like markers used by the
heuristic (a single quote is not JSON syntax)". In CHANGELOG, the #135 entry's wording was
changed the same way, and the #156 entry was added under Unreleased/Fixed.

## Complexity
- Measured class `"note {word " * N + verdict`: one scan covers every brace. Each later brace
  is then an O(1) dict hit, the prose check is bounded by the span to the next `{`, and
  `raw_decode` is skipped. Total O(n).
  - Wall-clock in the container: N=2000 0.006 s, 8000 0.020 s, 16000 0.042 s, 64000 0.34 s.
  - HQ base numbers: 0.9 s / 14.1 s / 56 s.
- Matched braces: the scan stops at the close and the parser jumps past it, so the regions
  scanned do not overlap. O(n).
- **Pathological classes, with bounds:**
  - (a) A brace that every earlier scan saw inside a string needs its own rescan. Each rescan
    is O(n), so the cost is O(r·n) for r such misses. Reaching that needs a quote/escape layout
    where all cached scans are inside a string at the brace. The alternating `{x} " {x} "` shape
    is covered, because the earlier scan sees every other brace outside a string.
  - (b) Braces that start like an object (`{"` or `{ }`-like) but fail `raw_decode` still pay
    the stdlib's O(pos) line count per failure, the same as base. That gives O(k·n) at C speed
    for k such braces. An unclosed one of these raises at once, because `"` is a marker. So only
    *closed* malformed `{"...}` candidates repeat.
  - Both classes are no worse than base.

## Tests (TDD: test commit precedes the fix)
`tests/test_json_parse_performance.py`:
- **Frozen oracle:** `_parse_json_response_base` / `_matching_brace_base`, a verbatim copy
  from base 1da2715. It has keyword hooks so the tests can instrument the scan and build
  altered variants. With the hooks unset, the logic is identical to base.
- **Differential test:** `random.Random(156)`, 4000 generated inputs plus the five named
  cases, plus seeds 1–3 with 1500 inputs each. Asserts new == base: the same returned object,
  or the same `JSONDecodeError.msg`. A sanity test checks that the corpus hits ok, Truncated
  and No-valid outcomes. The #152 residual appears only as a new==base comparison.
- **Anti-cases:** an oracle variant that drops `block` from the verdict words, and one that
  ignores `,` as a marker. Both are reported as disagreements by the same harness.
- **Bounded work (deterministic):** counts the characters examined by the brace scan helper.
  For base, that is `_matching_brace` via the hook, counted to its close or to the end. For the
  new code, it is `reviewer._scan_braces` wrapped the same way. The test asserts
  `work(2N) ≤ 2.2·work(N) + 200` and `work ≤ 3·len` for the measured shape and for a mixed shape.
- Note: this counter does not cover the `JSONDecodeError` line-count cost (item 3 above). That
  part is shown only by the wall-clock numbers.

### Bounded-work test on base (temporarily set `WORK = _work_base`; snapshot restored, not committed)
```
E       AssertionError: (894600, 3549200)
E       assert 3549200 <= ((2.2 * 894600) + 200)
E       AssertionError: (8504000, 33968000)
E       assert 33968000 <= ((2.2 * 8504000) + 200)
2 failed, 8 deselected
```
The two failures are the measured shape and the mixed shape.

## Commands
- `/workspace/.venv/bin/python -m pytest -q tests/test_json_parse_performance.py tests/test_json_parse_leading_prose.py tests/test_reviewer.py`: exit 0, 82 passed
- `env -u GIT_DIR -u GIT_WORK_TREE /workspace/.venv/bin/python -m pytest -q`: exit 0, 1211 passed, 2 skipped
- `/workspace/.venv/bin/python -m pytest -q` (raw env): exit 1, 16 failed (all `tests/test_release_tooling.py`, the known GIT_DIR container quirk), 1196 passed, 1 skipped

## Deviations
- Besides the scan helper, I added three small private helpers and module regexes beside the
  parser: `_object_like_unclosed`, `_decode_at`/`_UNDECODED`, and
  `_PROSE_WORD`/`_OBJECT_START`/`_OBJECT_MARKER`. The brief allowed "a new private helper"; I
  used several to keep each function small.
- The `raw_decode` pre-check was needed to reach linear time, because the stdlib's exception
  construction is O(pos).
