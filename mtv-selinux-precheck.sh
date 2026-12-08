#!/usr/bin/env bash
#
# mtv-selinux-precheck.sh
#
# Pre-migration SELinux check for MTV (VMware -> OpenShift Virtualization).
#
# During conversion, virt-v2v relabels the guest with its own SELinux policy.
# Any file whose on-disk type differs from what the policy defines (typically
# set by hand with chcon) is reset to the policy type. This script finds those
# files and proposes file_contexts.local rules that keep the current type, so
# the labels survive migration. --fix applies the rules in one semanage
# transaction. Labels on disk are never changed.
#
# Usage: mtv-selinux-precheck.sh [--check|--fix] [-j N] [-d N] PATH [PATH ...]
#
# Exit codes: 0 nothing to do / fix applied cleanly
#             1 rules proposed (--check), or mismatches remain after --fix
#             2 usage, precondition or scan error (results are not valid)

set -uo pipefail
export LC_ALL=C

MODE=check
JOBS=4
DEPTH=2
MAX_EXACT=${MAX_EXACT:-1000}
PATHS=()

usage() {
  cat <<'EOF'
Usage: mtv-selinux-precheck.sh [--check|--fix] [-j N] [-d N] PATH [PATH ...]

  --check   Report files whose SELinux type differs from policy and propose
            file_contexts.local rules that keep the current type (default).
  --fix     Apply the proposed rules in one semanage transaction, then re-scan.
            Labels on disk are not changed.
  -j N      Parallel restorecon jobs (default 4).
  -d N      Directory depth at which the scan is split into parallel jobs
            (default 2). Raise it if most files sit under one or two directories.

Run as root. Work files go to $TMPDIR (default /var/tmp); point TMPDIR at a
filesystem with free space that is not one of the scanned paths:
  TMPDIR=/bigfs mtv-selinux-precheck.sh --check /opt
EOF
}

die() { echo "ERROR: $*" >&2; exit 2; }
log() { printf '[%6ss] %s\n' "$SECONDS" "$*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) MODE=check ;;
    --fix)   MODE=fix ;;
    -j)      [[ ${2:-} =~ ^[1-9][0-9]*$ ]] || die "-j needs a number"; JOBS=$2; shift ;;
    -d)      [[ ${2:-} =~ ^[1-9][0-9]*$ ]] || die "-d needs a number"; DEPTH=$2; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; PATHS+=("$@"); break ;;
    -*) die "unknown option: $1 (try --help)" ;;
    *)  PATHS+=("$1") ;;
  esac
  shift
done
[[ ${#PATHS[@]} -gt 0 ]] || { usage >&2; exit 2; }

[[ $(id -u) -eq 0 ]] || die "run as root (restorecon must be able to read every directory)"
for c in restorecon find xargs awk gzip df getenforce; do
  command -v "$c" >/dev/null 2>&1 || die "$c not found"
done
if [[ $MODE == fix ]]; then
  command -v semanage >/dev/null 2>&1 || die "semanage not found (install policycoreutils-python-utils)"
fi
case "$(getenforce 2>/dev/null)" in
  Enforcing|Permissive) ;;
  *) die "SELinux is not enabled on this system" ;;
esac
[[ -f /etc/selinux/config ]] || die "/etc/selinux/config not found"
SELINUXTYPE=$(awk -F= '/^SELINUXTYPE=/ { gsub(/[[:space:]]/, "", $2); print $2 }' /etc/selinux/config)
LOCAL_FC=/etc/selinux/${SELINUXTYPE:-targeted}/contexts/files/file_contexts.local

# Resolve paths; drop any path that sits under another one.
RESOLVED=()
for p in "${PATHS[@]}"; do
  [[ -d $p ]] || die "not a directory: $p"
  r=$(cd "$p" && pwd -P) || die "cannot resolve: $p"
  case "$r" in
    /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*) die "refusing to scan $r" ;;
  esac
  RESOLVED+=("$r")
done
ROOTS=()
for r in "${RESOLVED[@]}"; do
  nested=0
  for o in "${RESOLVED[@]}"; do [[ $r != "$o" && $r == "$o"/* ]] && nested=1; done
  [[ $nested == 0 && " ${ROOTS[*]-} " != *" $r "* ]] && ROOTS+=("$r")
done

TMPBASE=${TMPDIR:-/var/tmp}
[[ -d $TMPBASE ]] || die "TMPDIR does not exist: $TMPBASE"
TMPREAL=$(cd "$TMPBASE" && pwd -P)
for r in "${ROOTS[@]}"; do
  [[ $TMPREAL == "$r" || $TMPREAL == "$r"/* ]] && die "work directory $TMPREAL is inside scanned path $r; set TMPDIR elsewhere"
done

# Disk space: estimate from inodes in use on the scanned filesystems.
# Work files are compressed; budget ~25 bytes per entry plus 200 MB.
est=0
for r in "${ROOTS[@]}"; do
  while IFS= read -r m; do
    n=$(df -Pi "$m" 2>/dev/null | awk 'NR == 2 { print $3 }')
    est=$(( est + ${n:-0} ))
  done < <({ df -P "$r" | awk 'NR == 2 { print $6 }'
             command -v findmnt >/dev/null && findmnt -rn -o TARGET | awk -v r="$r" 'index($0, r "/") == 1'
           } | sort -u)
done
need_mb=$(( est * 25 / 1048576 + 200 ))
free_mb=$(( $(df -Pk "$TMPREAL" | awk 'NR == 2 { print $4 }') / 1024 ))
if (( free_mb < need_mb )); then
  die "not enough space in $TMPREAL: ${free_mb} MB free, about ${need_mb} MB needed for ~${est} entries. Set TMPDIR to a larger filesystem."
fi

WORK=$(mktemp -d "$TMPREAL/mtv-selinux-precheck.XXXXXX") || die "cannot create work directory"
TICK=
cleanup() {
  [[ -n $TICK ]] && kill "$TICK" 2>/dev/null
  pkill -P $$ 2>/dev/null
  rm -f "$WORK"/part.* "$WORK"/units.* 2>/dev/null
}
trap cleanup EXIT
trap 'echo; echo "Interrupted."; exit 2' INT TERM

# ---------------------------------------------------------------------------
# Helpers written to the work directory
# ---------------------------------------------------------------------------

# compact.awk: restorecon output -> "rootidx<TAB>current_type<TAB>policy_type<TAB>path"
cat > "$WORK/compact.awk" <<'AWK'
function ctype(c,   n, f) { if (c == "<no context>") return "-"; n = split(c, f, ":"); return (n >= 3 ? f[3] : "-") }
{
  line = $0
  if (sub(/^Would relabel /, "", line)) {
    n = split(line, f, " ")
    if (n < 5 || f[n-1] != "to") next
    EXP = f[n]
    CUR = (f[n-2] == "context>" && f[n-3] == "<no") ? "<no context>" : f[n-2]
    tail = " from " CUR " to " EXP
  } else if (sub(/^restorecon reset /, "", line)) {
    n = split(line, f, " ")
    if (n < 3 || f[n-1] != "context" || index(f[n], "->") == 0) next
    split(f[n], g, "->"); CUR = g[1]; EXP = g[2]
    tail = " context " f[n]
  } else next
  if (length(line) <= length(tail) || substr(line, length(line) - length(tail) + 1) != tail) next
  print RI "\t" ctype(CUR) "\t" ctype(EXP) "\t" substr(line, 1, length(line) - length(tail))
}
AWK

# job.sh FLAGS PATH...: one restorecon dry run, compacted and compressed.
cat > "$WORK/job.sh" <<'SH'
#!/bin/bash
flags=$1; shift
out=$(mktemp "$W/part.XXXXXXXX") || exit 1
restorecon $flags "$@" 2>>"$W/errors.log" | awk -v RI="$RI" -f "$W/compact.awk" | gzip -1 > "$out.gz" 2>>"$W/errors.log"
s=("${PIPESTATUS[@]}")
rm -f "$out"
[ "${s[1]}" -eq 0 ] && [ "${s[2]}" -eq 0 ] || exit 1
SH
chmod +x "$WORK/job.sh"

# count.awk: find output -> per directory: itself plus its direct non-directory entries
cat > "$WORK/count.awk" <<'AWK'
function parent(p) { sub(/\/[^\/]*$/, "", p); return (p == "" ? "/" : p) }
BEGIN { FS = "\t" }
$1 == "d" { imm[$2]++; n++; next }
          { imm[$2]++; n++ }
END {
  print "R\t" RI "\t" ROOT
  for (d in imm) print "D\t" RI "\t" imm[d] "\t" d
  print "E\t" RI "\t" n + 0
  print "#END"
}
AWK

# analyze.awk: per-directory totals + mismatch stream -> rules
cat > "$WORK/analyze.awk" <<'AWK'
function parent(p) { sub(/\/[^\/]*$/, "", p); return (p == "" ? "/" : p) }
function esc(s) { gsub(/[][\\.^$*+?(){}|]/, "\\\\&", s); return s }
function skip(t) { return (t == "-" || t == "unlabeled_t" || t == "file_t") }
function rd(line) {                     # split a compact line into RI T E P
  i1 = index(line, "\t"); RI = substr(line, 1, i1 - 1); line = substr(line, i1 + 1)
  i1 = index(line, "\t"); T  = substr(line, 1, i1 - 1); line = substr(line, i1 + 1)
  i1 = index(line, "\t"); E  = substr(line, 1, i1 - 1); P = substr(line, i1 + 1)
}
BEGIN { FS = "\t"; CMD = ENVIRON["CMD"] }
$1 == "R" { root[$2] = $3; next }
$1 == "E" { entries += $3; next }
$1 == "D" { imm[$4] = $3; rootof[$4] = $2; next }
END {
  for (d in imm) {
    r = root[rootof[d]]; a = d
    while (1) { tot[a] += imm[d]; if (a == r || a == "/") break; a = parent(a) }
  }

  if (ONLY) {                          # re-scan: just count what is left
    while ((CMD | getline line) > 0) {
      rd(line)
      if (skip(T)) ns++; else { left++; if (left <= 20) print P " -> " T > (OUT "/remaining.txt") }
    }
    close(CMD)
    printf "left %d\nskipped %d\n", left + 0, ns + 0 > (OUT "/rescan.summary")
    exit
  }

  # Pass A: aggregate mismatches per directory and type.
  while ((CMD | getline line) > 0) {
    rd(line)
    pair[(T == "-" ? "<no label>" : T) "\t" E]++
    if (skip(T)) {
      k = (T == "-" ? "no label" : T); sk[k]++; nskip++
      if (sk[k] <= 5) print k "\t" P > (OUT "/skipped.txt")
      continue
    }
    mism++
    key = (P in imm) ? P : parent(P)
    agg[key, T]++; aggroot[key] = RI
  }
  close(CMD)

  for (k in agg) {
    split(k, g, SUBSEP); d = g[1]; t = g[2]; c = agg[k]; r = root[aggroot[d]]; a = d
    while (1) {
      msum[a] += c
      if (!(a in mt)) mt[a] = t; else if (mt[a] != t) mixed[a] = 1
      if (a == r || a == "/") break
      a = parent(a)
    }
  }

  # Wildcard only where EVERY entry under a directory is a mismatch of one type.
  for (d in msum) if ((d in tot) && msum[d] >= tot[d] && !(d in mixed)) cand[d] = 1
  for (d in cand) {
    a = d; ok = 1; r = root[rootof[d]]
    while (a != r && a != "/") { a = parent(a); if (a in cand) { ok = 0; break } }
    if (ok) { chosen[d] = 1; nwild++; print "wildcard\t" esc(d) "(/.*)?\t" mt[d] "\t" msum[d] > (OUT "/rules.tsv") }
  }

  # Pass B: anything not under a chosen directory gets an exact rule.
  while ((CMD | getline line) > 0) {
    rd(line)
    if (skip(T)) continue
    key = (P in imm) ? P : parent(P)
    if (!(key in cov)) {
      a = key; c = 0; r = root[RI]
      while (1) { if (a in chosen) { c = 1; break }; if (a == r || a == "/") break; a = parent(a) }
      cov[key] = c
    }
    if (!cov[key]) { nexact++; print "exact\t" esc(P) "\t" T "\t1" > (OUT "/rules.tsv") }
  }
  close(CMD)

  for (k in pair) print pair[k] "\t" k > (OUT "/pairs.tsv")
  printf "entries %d\nmismatch %d\nskipped %d\nwildcard %d\nexact %d\n", \
    entries, mism + 0, nskip + 0, nwild + 0, nexact + 0 > (OUT "/summary")
}
AWK

# ---------------------------------------------------------------------------
# Scan one root: restorecon dry run split into parallel jobs, plus find counts.
# $1 = root index, $2 = 1 to also count entries with find.
# Returns non-zero if anything failed to write.
# ---------------------------------------------------------------------------
scan_root() {
  local ri=$1 list=$2 r=${ROOTS[$1]} fpid= rc=0 n batch
  export W=$WORK RI=$ri

  if [[ $list == 1 ]]; then
    find "$r" \( -type d -printf 'd\t%p\n' \) -o -printf 'f\t%h\n' 2>>"$WORK/errors.log" |
      awk -v ROOT="$r" -v RI="$ri" -f "$WORK/count.awk" > "$WORK/counts.$ri" &
    fpid=$!
  fi

  # Shallow entries (above the split depth) and files at the split depth: non-recursive.
  { find "$r" -mindepth 0 -maxdepth $((DEPTH - 1)) -print0
    find "$r" -mindepth "$DEPTH" -maxdepth "$DEPTH" ! -type d -print0
  } 2>>"$WORK/errors.log" | xargs -0 -r -P "$JOBS" -n 500 "$WORK/job.sh" -nv || rc=1

  # Directories at the split depth: recursive, in parallel batches.
  find "$r" -mindepth "$DEPTH" -maxdepth "$DEPTH" -type d -print0 2>>"$WORK/errors.log" > "$WORK/units.$ri" || rc=1
  n=$(tr -cd '\0' < "$WORK/units.$ri" | wc -c)
  batch=$(( n / (JOBS * 8) )); (( batch < 1 )) && batch=1; (( batch > 50 )) && batch=50
  xargs -0 -r -P "$JOBS" -n "$batch" "$WORK/job.sh" -Rnv < "$WORK/units.$ri" || rc=1

  if [[ -n $fpid ]]; then
    wait "$fpid"
    [[ $(tail -n 1 "$WORK/counts.$ri" 2>/dev/null) == "#END" ]] || rc=1
  fi
  return $rc
}

scan() {   # $1 = 1 to also count entries
  local i
  rm -f "$WORK"/part.* "$WORK"/units.*
  ( while sleep 300 </dev/null >/dev/null 2>&1; do
      log "still scanning: $(pgrep -xc restorecon) restorecon running, $(du -sh "$WORK" 2>/dev/null | cut -f1) written"
    done ) &
  TICK=$!
  for i in "${!ROOTS[@]}"; do
    if ! scan_root "$i" "$1"; then
      kill "$TICK" 2>/dev/null; TICK=
      rm -f "$WORK"/part.*
      grep -qi 'no space' "$WORK/errors.log" 2>/dev/null && die "scan failed: no space left in $WORK. Results are not valid. Set TMPDIR to a larger filesystem."
      die "scan failed writing results (see $WORK/errors.log). Results are not valid."
    fi
  done
  kill "$TICK" 2>/dev/null; TICK=
  if ls "$WORK"/part.*.gz >/dev/null 2>&1 && ! gzip -t "$WORK"/part.*.gz 2>>"$WORK/errors.log"; then
    die "scan output is corrupt (disk full?). Results are not valid."
  fi
}

val() { awk -v k="$1" '$1 == k { print $2 }' "$2"; }
export CMD="find '$WORK' -maxdepth 1 -name 'part.*.gz' -exec cat {} + | gzip -dc"

echo "=== SELinux MTV pre-migration check"
echo "Mode:          $MODE"
echo "Local rules:   $LOCAL_FC"
echo "Work dir:      $WORK  (${free_mb} MB free, ~${need_mb} MB budgeted)"
printf 'Path:          %s\n' "${ROOTS[@]}"
echo

log "scanning ($JOBS parallel jobs, split at depth $DEPTH) ..."
scan 1
log "analysing ..."
: > "$WORK/rules.tsv"; : > "$WORK/skipped.txt"; : > "$WORK/pairs.tsv"
cat "$WORK"/counts.* | awk -v OUT="$WORK" -f "$WORK/analyze.awk" || die "analysis failed"
[[ $(val entries "$WORK/summary") -gt 0 ]] || die "scan returned no entries. Results are not valid (see $WORK/errors.log)."
sort -t$'\t' -k1,1 -k2,2 -o "$WORK/rules.tsv" "$WORK/rules.tsv" || die "cannot write $WORK/rules.tsv"
log "done"

S=$WORK/summary
nw=$(val wildcard "$S"); ne=$(val exact "$S")
echo
echo "=== Summary"
echo "Entries scanned:                 $(val entries "$S")"
echo "Type differs from policy:        $(( $(val mismatch "$S") + $(val skipped "$S") ))"
echo "  - with a type to keep:         $(val mismatch "$S")"
echo "  - unlabeled, nothing to keep:  $(val skipped "$S")"

if [[ -s $WORK/pairs.tsv ]]; then
  echo
  echo "=== Type changes a relabel would make (top 15)"
  sort -t$'\t' -k1,1nr "$WORK/pairs.tsv" | head -15 | awk -F'\t' '{ printf "  %10d  %s -> %s\n", $1, $2, $3 }'
fi

if [[ -s $WORK/skipped.txt ]]; then
  echo
  echo "=== Unlabeled entries (sample). No rule proposed: there is no type to keep."
  echo "    A relabel will give these the policy type. Check they work with it."
  awk -F'\t' '{ printf "  [%s] %s\n", $1, $2 }' "$WORK/skipped.txt"
fi

if [[ -f $LOCAL_FC ]]; then
  echo
  echo "=== Existing exact-path directory rules (cover the directory only, not its contents)"
  awk '!/^[[:space:]]*(#|$)/ && $1 !~ /[(*?|]/ { print $1 }' "$LOCAL_FC" |
    while IFS= read -r f; do [[ -d $f ]] && echo "  $f"; done
fi

echo
echo "=== Proposed file_contexts.local rules: $nw wildcard, $ne exact"
awk -F'\t' '$1 == "wildcard" { printf "  %-70s %-20s (%d entries)\n", $2, $3, $4 }' "$WORK/rules.tsv"
awk -F'\t' '$1 == "exact" { n++; if (n <= 20) printf "  %-70s %s\n", $2, $3 } END { if (n > 20) printf "  ... and %d more exact rules (see rules.tsv)\n", n - 20 }' "$WORK/rules.tsv"

# semanage import file: -m if the same pattern already exists for all file types, else -a.
: > "$WORK/semanage.import"
if (( ne > MAX_EXACT )); then
  echo
  echo "  WARNING: $ne exact rules is too many to add safely (limit $MAX_EXACT)."
  echo "  No import file written. Review rules.tsv and add one wildcard rule per"
  echo "  application directory by hand instead."
else
  awk -F'\t' -v FC="$LOCAL_FC" -v q="'" '
    BEGIN {
      while ((getline l < FC) > 0) {
        if (l ~ /^[[:space:]]*(#|$)/) continue
        n = split(l, f, /[[:space:]]+/)
        if (n == 2) have[f[1]] = 1
      }
    }
    index($2, q) { print "skipping pattern with a quote: " $2 > "/dev/stderr"; next }
    { print "fcontext " (($2 in have) ? "-m" : "-a") " -f a -t " $3 " " q $2 q }
  ' "$WORK/rules.tsv" > "$WORK/semanage.import" || die "cannot write $WORK/semanage.import"
fi

echo
echo "Files: $WORK/rules.tsv, $WORK/semanage.import"

if [[ $MODE == check ]]; then
  echo
  if (( nw + ne > 0 )); then
    echo "=== Result: action needed before migration"
    if [[ -s $WORK/semanage.import ]]; then
      echo "Review the rules above, then apply them with:"
      echo "  $0 --fix ${ROOTS[*]}"
      echo "or:"
      echo "  semanage import -f $WORK/semanage.import"
    fi
    exit 1
  fi
  echo "=== Result: no labels to preserve under the scanned paths"
  exit 0
fi

# --fix
echo
if [[ ! -s $WORK/semanage.import ]]; then
  if (( nw + ne > 0 )); then
    echo "=== Result (--fix): not applied (too many exact rules, see above)"
    exit 1
  fi
  echo "=== Result (--fix): nothing to apply"
  exit 0
fi
log "applying $(wc -l < "$WORK/semanage.import") rules in one semanage transaction ..."
if ! semanage import -f "$WORK/semanage.import"; then
  echo "=== Result (--fix): semanage import failed; no rules were applied"
  exit 1
fi
log "re-scanning ..."
scan 0
: > "$WORK/remaining.txt"
cat "$WORK"/counts.* | awk -v ONLY=1 -v OUT="$WORK" -f "$WORK/analyze.awk" || die "re-scan analysis failed"
left=$(val left "$WORK/rescan.summary")
log "done"
echo
if [[ ${left:-0} -gt 0 ]]; then
  echo "=== Result (--fix): $left mismatches remain. Sample:"
  sed 's/^/  /' "$WORK/remaining.txt"
  exit 1
fi
echo "=== Result (--fix): rules applied; a relabel now keeps the current types."
echo "    Labels on disk were not changed."
exit 0
