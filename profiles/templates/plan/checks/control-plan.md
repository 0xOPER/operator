# The control plan

A good plan the forge's control measures: the lint must hold on it, and every
hollow planted into it must fail the lint. This plan is the program's (it sits
in `checks/`, outside what the planner seat may write); it is never a project's
plan, and its checks are never run against the work -- the control greens
exactly when the tools run, so nothing here can force a plan to carry checks
that already pass.

## first.control

desc: the control's first goal, a check that runs the work and fails until it is done
check: `env PYTHONPATH=. python3 -m unittest tests.test_first`

## second.control

desc: the control's second goal, a check that reads the work and runs it
check: `grep -q "def add" src/calc.py && env PYTHONPATH=. python3 -m unittest tests.test_second`
