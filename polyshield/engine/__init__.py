"""The analysis engine: pure functions that examine a file's bytes.

Nothing in this package uses Flask, the database or the network. That keeps
it safe and fast to run inside the isolated child process, and lets the
dataset and training scripts (build step 3) use exactly the same code.
"""
