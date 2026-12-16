#!/bin/sh
# operator -- the manager's door inside the operator seat's jail, and nothing
# else: bin/ctl.py serves it on /op-ctld.sock and bin/lib/op-ctl.py carries the
# ask. spawn.py binds this file first on the jail's PATH, so no `operator` on
# the host's directories shadows it.
exec python3 -I /engine/op-ctl.py "$@"
