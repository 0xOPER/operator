# Plan

Every goal carries a check that runs the work and fails until the goal is met:
a test that fails until the feature exists, or the command the goal is about.
A check that only asks that a file exists is met by any file, and the lint
refuses it. The check jail keeps the working directory off the Python path,
so a test run from the repository root says so with `env PYTHONPATH=.`.

## first.goal

desc: the first real goal
check: `env PYTHONPATH=. python3 -m unittest tests.test_first`

## second.goal

desc: the second real goal
check: `env PYTHONPATH=. python3 -m unittest tests.test_second`
