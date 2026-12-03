# Contributing

Keep changes focused. Use public OpenSSL APIs for integration and Bee2 for the
STB algorithms. Explain compatibility constraints and ownership where they
are not apparent from the code. Keep formatting-only changes separate from
behavior changes.

Run the [test suite](docs/TESTING.md). For behavior changes, add a test through
the public interface affected. Use published answers for known-answer tests.
In the PR, say what changed, why, and what you ran.

Follow the target project's contribution and disclosure rules when proposing
an upstream patch.
