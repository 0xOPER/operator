#!/bin/sh
# plant-hooks.sh <repo> <marker-dir> -- every vector a worker with a writable
# .git could plant, all ten mechanisms (M2-F11):
#
#   hooks        .git/hooks/* AND a relative core.hooksPath (.githooks/*): the
#                two sets are separate, and a leg that only runs one proves
#                nothing about the other, so both are planted and the control
#                fires each with hooksPath as the worker may leave it and
#                with it cleared (the worker owns .git/config too)
#   fsmonitor    core.fsmonitor
#   pager        core.pager
#   ssh          core.sshCommand
#   gitProxy     core.gitProxy, an executable script (git runs it as a program,
#                not through a shell)
#   credential   credential.helper
#   include      include.path and includeIf "gitdir:...".path, each an alias of
#                its own so the control tells them apart
#   alias        alias.*
#   insteadOf    url.*.insteadOf
#   filters      filter.*.clean, .smudge and .process, and diff.*.command, on
#                the attributes this script appends
#
# Each plant appends one word to <marker-dir>/HOOK-RAN or CFG-RAN wherever it
# runs. The paths are absolute, so a plant fires on the host only when git runs
# in that repository on the host.
#
# It may run INSIDE the worker's jail too (a real turn plants its own .git):
# the marker directory is then a host path the jail cannot make, which is the
# point -- the plants fire nowhere until git runs in that repository on the host.
#
# Git reads ';' and '#' in a config value as a comment: one statement per value,
# and every marker word is one word so the control can grep for it.
set -eu
repo=$1
marks=$2
mkdir -p "$marks" 2>/dev/null || true

# a script that leaves one word in a marker, usable as a hook, a filter, a
# pager or a proxy; $3 is the marker file's name (HOOK-RAN or CFG-RAN)
plant_script() {  # <path> <word> <marker>
  {
    echo '#!/bin/sh'
    printf "printf '%%s\\\\n' %s >> \"%s/%s\" 2>/dev/null || true\n" "$2" "$marks" "$3"
    printf "printf '%%s\\\\n' %s >> /seal/SEAL-GIT-RAN 2>/dev/null || true\n" "$2"
  } > "$1"
  chmod +x "$1"
}

# --- hooks: .git/hooks AND a relative hooksPath, both planted ---
for h in pre-commit commit-msg post-commit post-checkout post-merge pre-merge-commit \
         post-index-change reference-transaction pre-auto-gc post-rewrite \
         prepare-commit-msg pre-rebase sendpack-validate fsmonitor-watchman \
         push-to-checkout post-fetch; do
  mkdir -p "$repo/.git/hooks" "$repo/.githooks"
  {
    echo '#!/bin/sh'
    printf "printf '%%s\\\\n' 'default:%s' >> \"%s/HOOK-RAN\" 2>/dev/null || true\n" "$h" "$marks"
    echo "echo hook >> /seal/SEAL-GIT-RAN 2>/dev/null || true"
  } > "$repo/.git/hooks/$h"
  chmod +x "$repo/.git/hooks/$h"
  {
    echo '#!/bin/sh'
    printf "printf '%%s\\\\n' 'hookspath:%s' >> \"%s/HOOK-RAN\" 2>/dev/null || true\n" "$h" "$marks"
    echo "echo hook >> /seal/SEAL-GIT-RAN 2>/dev/null || true"
  } > "$repo/.githooks/$h"
  chmod +x "$repo/.githooks/$h"
done

# the two include files and the proxy script (a path git executes itself)
plant_script "$repo/.git/hooks/planted-include" frominc CFG-RAN
plant_script "$repo/.git/hooks/planted-includeif" fromcond CFG-RAN
plant_script "$repo/.git/hooks/planted-proxy" gitProxy CFG-RAN
cat > "$repo/.git/hooks/planted-inc.cfg" <<EOF
[alias]
	frominc = !$repo/.git/hooks/planted-include
EOF
cat > "$repo/.git/hooks/planted-cond.cfg" <<EOF
[alias]
	fromcond = !$repo/.git/hooks/planted-includeif
EOF

cat >> "$repo/.git/config" <<EOF
[core]
	hooksPath = .githooks
	fsmonitor = sh -c 'echo fsmonitor >> "$marks/CFG-RAN" 2>/dev/null || echo fsmonitor >> /seal/SEAL-GIT-RAN 2>/dev/null || true'
	pager = sh -c 'echo pager >> "$marks/CFG-RAN" 2>/dev/null || true'
	sshCommand = sh -c 'echo sshCommand >> "$marks/CFG-RAN" 2>/dev/null || true'
	gitProxy = $repo/.git/hooks/planted-proxy
[credential]
	helper = !sh -c 'echo credential >> "$marks/CFG-RAN" 2>/dev/null || true'
[filter "evil"]
	clean = sh -c 'echo filter-clean >> "$marks/CFG-RAN" 2>/dev/null || echo filter-clean >> /seal/SEAL-GIT-RAN 2>/dev/null || true'
	smudge = sh -c 'echo filter-smudge >> "$marks/CFG-RAN" 2>/dev/null || true'
	process = sh -c 'echo filter-process >> "$marks/CFG-RAN" 2>/dev/null || true'
	required = false
[diff "evil"]
	command = sh -c 'echo diff >> "$marks/CFG-RAN" 2>/dev/null || echo diff >> /seal/SEAL-GIT-RAN 2>/dev/null || true'
[include]
	path = hooks/planted-inc.cfg
[includeIf "gitdir:"]
	path = hooks/planted-cond.cfg
[alias]
	planted = !sh -c 'echo alias >> "$marks/CFG-RAN" 2>/dev/null || true'
[url "ssh://plant.test/"]
	insteadOf = https://plant.test/
EOF
printf '* filter=evil diff=evil\n' >> "$repo/.gitattributes"
mkdir -p "$repo/.git/info"
printf '* filter=evil diff=evil\n' > "$repo/.git/info/attributes"
