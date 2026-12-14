"""Local session check only, no real accounts and no network calls."""

import statistics
import tempfile
import time
from pathlib import Path

from auth import Auth, context, password


def main():
    with tempfile.TemporaryDirectory() as tmp:
        a = Auth(Path(tmp) / "test.db")
        try:
            with a.db:
                a.db.execute(
                    "INSERT INTO users(id,login,password) VALUES('sample','test',?)",
                    (password("sample-only-1"),),
                )
            key = a.login(
                "test", "sample-only-1", context("192.0.2.1", "sample", "demo")
            )
            samples = []
            for _ in range(5000):
                start = time.perf_counter_ns()
                a.current(key, context("192.0.2.1", "sample", "demo"))
                samples.append((time.perf_counter_ns() - start) / 1e6)
            print(
                f"n=5000 session+context p95_ms={statistics.quantiles(samples, n=100)[94]:.4f}"
            )
        finally:
            a.db.close()


if __name__ == "__main__":
    main()
