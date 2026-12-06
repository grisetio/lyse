-- G-READ query set for `lyse q` (ARCHITECTURE.md 3.9).
--
-- `scripts/perf-gate.py` runs every statement below as
--   lyse q '<statement>'
-- under hyperfine (-N --warmup 20 --runs 200) and gates the median at 5 ms.
-- It also runs EXPLAIN QUERY PLAN on each statement against the synthetic
-- snapshot and fails a statement that scans a table without an index, unless
-- the block is marked `-- plan: scan-ok`.
--
-- Format: each statement starts with a `-- name: <id>` line, may carry
-- `-- why:` and `-- plan:` lines, and ends with `;` at the end of a line.
--
-- Schema assumed here (facts.db tables of ARCHITECTURE.md 4.2, claims.db
-- attached as schema `claims` by the CLI). The authoritative DDL lands with
-- facts.db publication in Step 3; it must keep these columns and indexes, or
-- this file changes in the same commit.
--
--   meta(key TEXT PRIMARY KEY, value)
--   seg(va INTEGER PRIMARY KEY, size, file_off, file_size, perm, kind, slice_off, name)
--   fn(entry_va INTEGER PRIMARY KEY, size, name, lib, n_blocks, fn_hash_ver,
--      fn_hash, c_need_gen, asm_need_gen, engine)          index fn(lib, entry_va)
--   call(caller_va, site_va, callee_va, kind)              index call(callee_va, site_va)
--                                                          index call(caller_va, site_va)
--   xref(from_va, to_va, fn_va, kind)                      index xref(to_va, from_va)
--                                                          index xref(fn_va, from_va)
--   str(va INTEGER PRIMARY KEY, file_off, len, enc, handle) index str(handle)
--   imp(slot_va INTEGER PRIMARY KEY, stub_va, lib, sym, ordinal, file_off, len)
--                                                          index imp(sym)
--   type(id INTEGER PRIMARY KEY, kind, size, name)         index type(name)
--   claims.claim(id INTEGER PRIMARY KEY, slice_sha256, binary_sha256, slice_id,
--      entry_va, kind, value, tier, rev, retracted, contradicted)
--                                                          index claim(slice_sha256, entry_va, kind)
--                                                          index claim(slice_sha256, kind, entry_va)
--   claims.check(id INTEGER PRIMARY KEY, claim_id, mode, verdict, att_id)
--                                                          index check(claim_id)
--
-- Synthetic fixture contract (`lyse-bench perf-synth`, see scripts/perf-gate.py):
--   slice_sha256   48e9ed03e050e36cf2838c94b2febacffa95c016c2a285d7c53d1ba5fe4e79ca
--                  (SHA-256 of "lyse-perf-synth-v1")
--   fn             20000 functions, entry_va = 0x100004000 + 0x80 * i, size 0x80;
--                  every 5th function has lib = 1
--   call           about 8 call sites per function
--   str            50000 strings at 0x100800000 + 0x40 * i
--   imp            2000 import slots at 0x100900000 + 8 * i, stub_va = 0x100700000 + 12 * i
--   claims.claim   3 claims (name, sig, note) on every function with i % 4 == 0;
--                  each sig claim has one passed check
--   Probe values:  function i = 1232 -> entry_va 0x10002A800;
--                  string i = 64 -> 0x100801000; import slot i = 2 -> 0x100900010.

-- name: meta_gen
-- why: generation check done before every read (INV-GEN-1)
SELECT value FROM meta WHERE key = 'gen';

-- name: fn_by_entry
-- why: `lyse view 0x<va>` freshness check reads need_gen for one function (INV-GEN-2)
SELECT entry_va, size, name, lib, c_need_gen, asm_need_gen, engine
FROM fn
WHERE entry_va = 0x10002A800;

-- name: fn_containing_va
-- why: map an arbitrary code address to its function
SELECT entry_va, size, name
FROM fn
WHERE entry_va <= 0x10002A834
ORDER BY entry_va DESC
LIMIT 1;

-- name: seg_for_va
-- why: `lyse mem` resolves VA -> file offset through seg (ARCHITECTURE.md 3.3)
SELECT va, size, file_off, file_size, perm, kind, slice_off
FROM seg
WHERE va <= 0x10002A834
ORDER BY va DESC
LIMIT 1;

-- name: callers_of
-- why: who calls this function
SELECT c.caller_va, c.site_va, f.name
FROM call AS c
JOIN fn AS f ON f.entry_va = c.caller_va
WHERE c.callee_va = 0x10002A800
ORDER BY c.site_va
LIMIT 200;

-- name: callees_of
-- why: what this function calls, in address order
SELECT c.site_va, c.callee_va, c.kind, f.name
FROM call AS c
LEFT JOIN fn AS f ON f.entry_va = c.callee_va
WHERE c.caller_va = 0x10002A800
ORDER BY c.site_va;

-- name: callers_depth2
-- why: two-level caller tree, a common triage question
WITH RECURSIVE up(va, depth) AS (
    SELECT 0x10002A800, 0
    UNION
    SELECT c.caller_va, up.depth + 1
    FROM call AS c
    JOIN up ON c.callee_va = up.va
    WHERE up.depth < 2
)
SELECT DISTINCT va, depth FROM up WHERE depth > 0 ORDER BY depth, va LIMIT 200;

-- name: xrefs_to_string
-- why: which instructions reference this string
SELECT x.from_va, x.fn_va, x.kind
FROM xref AS x
WHERE x.to_va = 0x100801000
ORDER BY x.from_va
LIMIT 200;

-- name: strings_used_by_fn
-- why: string handles referenced from one function
SELECT x.from_va, s.handle, s.len, s.enc
FROM xref AS x
JOIN str AS s ON s.va = x.to_va
WHERE x.fn_va = 0x10002A800
ORDER BY x.from_va;

-- name: str_by_va
-- why: handle lookup for a string address
SELECT va, file_off, len, enc, handle FROM str WHERE va = 0x100801000;

-- name: import_callers
-- why: who calls an imported function, through its stub
SELECT i.lib, i.sym, c.caller_va, c.site_va
FROM imp AS i
JOIN call AS c ON c.callee_va = i.stub_va
WHERE i.slot_va = 0x100900010
ORDER BY c.site_va
LIMIT 200;

-- name: app_fn_page
-- why: page through application functions (library matches filtered)
SELECT entry_va, size, name, c_need_gen
FROM fn
WHERE lib = 0 AND entry_va >= 0x10002A800
ORDER BY entry_va
LIMIT 50;

-- name: type_by_id
-- why: type layout lookup
SELECT id, kind, size, name FROM type WHERE id = 42;

-- name: claims_for_fn
-- why: every claim revision on one function, for the trailer (INV-CLM-2)
SELECT id, kind, value, tier, rev, retracted, contradicted
FROM claims.claim
WHERE slice_sha256 = '48e9ed03e050e36cf2838c94b2febacffa95c016c2a285d7c53d1ba5fe4e79ca'
  AND entry_va = 0x10002A800
ORDER BY kind, rev DESC;

-- name: claim_checks_for_fn
-- why: claims with their check verdicts (`check` is an SQL keyword, so it is quoted)
SELECT cl.id, cl.kind, cl.tier, ck.mode, ck.verdict, ck.att_id
FROM claims.claim AS cl
LEFT JOIN claims."check" AS ck ON ck.claim_id = cl.id
WHERE cl.slice_sha256 = '48e9ed03e050e36cf2838c94b2febacffa95c016c2a285d7c53d1ba5fe4e79ca'
  AND cl.entry_va = 0x10002A800
ORDER BY cl.id;

-- name: renamed_fns_page
-- why: current name claims joined to functions, one page
SELECT f.entry_va, f.size, cl.value, cl.tier
FROM claims.claim AS cl
JOIN fn AS f ON f.entry_va = cl.entry_va
WHERE cl.slice_sha256 = '48e9ed03e050e36cf2838c94b2febacffa95c016c2a285d7c53d1ba5fe4e79ca'
  AND cl.kind = 'name'
  AND cl.retracted = 0
  AND cl.entry_va >= 0x10002A800
ORDER BY cl.entry_va
LIMIT 50;
