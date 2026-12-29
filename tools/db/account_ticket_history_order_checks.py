"""Real PG17 differential checks of the exact old/new history-order predicate.

No guard or trigger is disabled. Synthetic VALUES are isolated from app rows;
we extract the predicate text from immutable migrations and check that the
function is otherwise byte-for-byte unchanged.
"""
from pathlib import Path
import random


def predicate_sql(migrations: Path):
    def body(name):
        text = (migrations / name).read_text()
        start = text.index("CREATE OR REPLACE FUNCTION app.validate_account_access_tickets()")
        return text[start:text.index("$$;", start) + 3]

    old_fn = body("0066_account_ticket_cut_drain.sql")
    new_fn = body("0069_account_ticket_history_order.sql")
    old_start = old_fn.index("        SELECT 1\n        FROM sequenced AS earlier\n")
    old = old_fn[old_start:old_fn.index("\n    ) OR (", old_start)]
    new_lag = new_fn.index("lag(max_at) OVER (ORDER BY seq)")
    new_start = new_fn.rindex("        SELECT 1\n        FROM (", 0, new_lag)
    new = new_fn[new_start:new_fn.index("\n    ) OR (", new_start)]
    assert old_fn.count(old) == 1 and old_fn.replace(old, new) == new_fn, (
        "validator changed outside inversion predicate"
    )
    return old, new


def values_cte(rows):
    if not rows:
        return "WITH sequenced(seq,at) AS (SELECT NULL::bigint,NULL::timestamptz WHERE false) "
    # Only seeded synthetic integers and NULL. No account or caller input.
    values = ",".join(
        "(" + ("NULL::bigint" if seq is None else f"{seq}::bigint") + ","
        + ("NULL::timestamptz" if at is None else f"to_timestamp({at})") + ")"
        for seq, at in rows
    )
    return "WITH sequenced(seq,at) AS (VALUES " + values + ") "


def inversion(rows):
    # Independent closed mathematical oracle, not a copy of the LAG query.
    return any(s1 is not None and t1 is not None and s2 is not None and t2 is not None
               and s1 < s2 and t1 > t2 for s1, t1 in rows for s2, t2 in rows)


def check(migrations, session):
    old, new = predicate_sql(migrations)
    explicit = [[], [(1, 0)], [(1, 9), (1, 0)], [(1, 0), (2, 0)],
                [(1, 9), (2, 1), (3, 2)], [(1, 1), (2, 2), (3, 1)],
                [(1, 9), (2, None), (3, 1)], [(1, 10), (None, 0)],
                [(1, 0), (1, 10), (2, 5)], [(1, 5), (2, 0), (2, 10)],
                [(3, 0), (1, 1), (2, 2)], [(None, None), (None, 9), (2, None)],
                [(1, 1), (4, 8), (7, 9)], [(1, 4), (4, 4), (7, 4)],
                [(1, -2), (2, -3), (3, -1)]]
    rng = random.Random(4097)
    samples = explicit + [
        [(rng.choice([None, *range(-4, 13)]), rng.choice([None, *range(-12, 13)]))
         for _ in range(rng.randrange(0, 65))]
        for _ in range(512)
    ]
    # Also many shuffled monotonic/same-time sequences (random malformed
    # cases would otherwise almost always be inversions).
    for _ in range(128):
        rows = [(i, i // 4) for i in range(rng.randrange(0, 65))]
        rng.shuffle(rows)
        samples.append(rows)
    def evaluate(rows, left, right):
        cte = values_cte(rows)
        return session.send(f"SELECT EXISTS ({cte}{left}), EXISTS ({cte}{right});")
    positives = 0
    for i, rows in enumerate(samples):
        want = inversion(rows)
        positives += want
        expected = ["t|t" if want else "f|f"]
        received = evaluate(rows, old, new)
        assert received == expected, (f"history order case {i}", received, expected)
    mutants = [
        ("strict equal timestamps", new.replace("min_at < previous_max_at", "min_at <= previous_max_at"), explicit[3]),
        ("null groups", new.replace("WHERE seq IS NOT NULL AND at IS NOT NULL", ""), explicit[6]),
        ("duplicate previous maximum", new.replace("lag(max_at)", "lag(min_at)"), explicit[8]),
        ("duplicate current minimum", new.replace("min(at) AS min_at", "max(at) AS min_at"), explicit[9]),
    ]
    for label, changed, rows in mutants:
        assert changed != new
        observed = evaluate(rows, old, changed)
        assert observed in (["t|f"], ["f|t"]), (label, observed)
    print(f"0069 differential order: {len(samples)}/{len(samples)} exact cases; {positives} inversion, "
          f"{len(samples)-positives} no inversion; seed4097, {len(mutants)}/{len(mutants)} negative mutants detected; "
          "other validator bytes unchanged", flush=True)
