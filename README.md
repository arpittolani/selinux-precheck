# mtv-selinux-precheck

Pre-migration SELinux check for VMware to OpenShift Virtualization migrations
with the Migration Toolkit for Virtualization (MTV).

It finds files whose SELinux labels will be **reset by the migration** and
creates the `semanage fcontext` rules that keep them, before you migrate.

## The problem

During conversion, MTV (virt-v2v and virt-customize) relabels the guest
filesystem using the guest's own SELinux policy. Every file is set to the type
the policy defines for its path.

Files labelled by hand with `chcon`, and not backed by a `semanage fcontext`
rule, lose their label. A typical case:

```
/opt/app/bin/start.sh    labelled bin_t by hand
                         policy says default_t (no rule for this path)
after migration          default_t  ->  service fails to start under systemd
```

This is not a migration bug. Any `restorecon` or autorelabel on the source VM
would do the same. But production VMs are rarely relabelled, so the problem
first shows up after cutover. Excluding these paths from the relabel isn't
practical either, because nobody knows in advance which paths are affected.

## What the script does

1. **Dry-run relabel.** Runs `restorecon -Rnv` on the paths you give it. This
   lists every file the migration relabel would change. Nothing is modified.
2. **Counts every entry** with `find`, so it knows how many files each
   directory holds.
3. **Sorts the mismatches into two groups:**
   - **Real type to keep** (for example `bin_t` where policy says `default_t`).
     These get a rule.
   - **Unlabeled** (`unlabeled_t`, `file_t` or no label at all). Reported
     only. There is no type to keep, and the relabel will give them the
     correct policy type.
4. **Proposes the fewest rules.** One wildcard rule per directory whose whole
   subtree has the same non-policy type (`/opt/app(/.*)?  bin_t`), and
   exact-path rules for the rest.
5. **`--fix`** applies the rules in one `semanage import` transaction and
   re-scans to confirm. Labels on disk are never changed.

After the rules are in place, the migration relabel keeps the current types.

## Requirements

- RHEL 8 or 9 (also parses the older RHEL 7 `restorecon` output format)
- SELinux Enforcing or Permissive
- Run as root
- `policycoreutils` (`restorecon`), `findutils`, `gawk`, `gzip`, `coreutils`
- `policycoreutils-python-utils` (`semanage`) for `--fix`

## Usage

```
mtv-selinux-precheck.sh [--check|--fix] [-j N] [-d N] PATH [PATH ...]
```

| Option | Description |
|---|---|
| `--check` | Report and propose rules. Changes nothing. (default) |
| `--fix` | Scan, apply the proposed rules with `semanage import`, then re-scan. |
| `-j N` | Parallel `restorecon` jobs. Default 4. |
| `-d N` | Directory depth at which the scan is split into parallel jobs. Default 2. |

| Environment | Description |
|---|---|
| `TMPDIR` | Where work files go. Default `/var/tmp`. Must not be inside a scanned path. |
| `MAX_EXACT` | Maximum number of exact-path rules written to the import file. Default 1000. |

### Examples

Check one application path:

```bash
./mtv-selinux-precheck.sh --check /opt/myapp
```

Large VM, 12 parallel jobs, work files on a filesystem with space:

```bash
TMPDIR=/var/new_tmp ./mtv-selinux-precheck.sh --check -j 12 /opt
```

Check every non-OS top-level directory, when you don't know where the
applications are:

```bash
APP_DIRS=$(find / -mindepth 1 -maxdepth 1 -type d \
  ! -name proc ! -name sys ! -name dev ! -name run ! -name tmp \
  ! -name var ! -name usr ! -name etc ! -name boot ! -name root \
  ! -name home ! -name media ! -name mnt ! -name lost+found)
TMPDIR=/var/new_tmp ./mtv-selinux-precheck.sh --check -j 12 $APP_DIRS
```

Add application directories under `/var` explicitly if you have them (for
example `/var/lib/mongo`).

Long runs: use `nohup`, `tmux` or `screen` so a dropped SSH session does not
stop the scan:

```bash
nohup bash -c 'time ./mtv-selinux-precheck.sh --check -j 12 /opt' > precheck.log 2>&1 &
```

## Recommended workflow

1. **`--check`** on the application paths of each VM.
2. **Review** the proposed rules. The script keeps whatever type is on disk
   today, including labels that were wrong in the first place.
3. **Apply** the import file from the check run (no second scan needed):
   ```bash
   semanage import -f /var/tmp/mtv-selinux-precheck.XXXXXX/semanage.import
   ```
   Or run `--fix`, which scans again, applies and verifies in one go.
4. **Relabel unlabeled paths on the source** ahead of the migration window,
   if the report lists any:
   ```bash
   restorecon -Rv /path/reported/as/unlabeled
   ```
   This is the same change the migration would make. Doing it beforehand
   takes the relabel time out of the window, and any application impact
   shows up while you can still roll back.
5. **Migrate.**

## Output

The report shows:

- entries scanned, and how many differ from policy
- the type changes a relabel would make (for example `bin_t -> default_t`, with counts)
- a sample of unlabeled entries
- existing exact-path directory rules in `file_contexts.local` that cover the
  directory but not its contents
- the proposed rules

Files kept in the work directory (`$TMPDIR/mtv-selinux-precheck.XXXXXX/`):

| File | Content |
|---|---|
| `summary` | Totals: entries, mismatches, skipped, wildcard and exact rule counts |
| `rules.tsv` | Proposed rules: kind, pattern, type, entries covered |
| `semanage.import` | Ready for `semanage import -f` |
| `pairs.tsv` | Count of each current-type to policy-type change |
| `skipped.txt` | Sample of unlabeled entries |
| `errors.log` | `restorecon` and `find` errors |

Intermediate scan files are compressed and deleted at exit.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing to keep, or `--fix` applied cleanly |
| 1 | Rules proposed (`--check`), or mismatches remain after `--fix` |
| 2 | Usage, precondition or scan error. Results are **not** valid. |

## How the parallel split works (`-d`)

`restorecon` walks a directory tree single-threaded. The script cuts the tree
at depth `-d` and scans the pieces in parallel. Everything above the cut is
checked separately, so nothing is missed or checked twice.

```
/opt                         depth 0
├── appA                     depth 1
│   ├── data    (5M files)   depth 2   <- one parallel unit with -d 2
│   └── logs    (1M files)   depth 2   <- one parallel unit with -d 2
└── appB                     depth 1
    └── store  (20M files)   depth 2   <- runs alone at the end
        ├── 2024 (10M)       depth 3   <- separate units with -d 3
        └── 2025 (10M)       depth 3
```

If the scan ends with one `restorecon` running alone for a long time, one
directory at the cut depth holds most of the files. Raise `-d` next time. The
depth changes speed only, never the result.

## Performance

Measured on a RHEL 8 VM with 37.25 million files under `/opt`, `-j 12`:

- total run time 67 minutes, almost all of it the `restorecon` scan
- work directory peaked at about 220 MB

The analysis step processes about 3.5 million entries in roughly 10 seconds
with under 20 MB of memory. Run time is dominated by how fast storage can
serve metadata. If the VM is storage-bound, more jobs won't help.

## Safety

- `--check` changes nothing. `--fix` only adds policy rules; it never changes
  labels on disk.
- `semanage import` is one transaction: all rules are added, or none.
- Refuses to scan `/`, `/proc`, `/sys`, `/dev` and `/run`.
- Refuses to start if the work directory is inside a scanned path.
- Checks free space before starting, estimated from inodes in use.
- Stops with exit code 2 if any write fails or the scan returns nothing, and
  deletes its partial files. It never reports a clean result from an
  incomplete scan.
- Writes no import file if more than `MAX_EXACT` exact rules would be needed.
  Write one wildcard rule per application directory by hand instead.

## Limitations

- **Network mounts.** `restorecon` skips filesystems without SELinux label
  support (NFS, CIFS), as the migration does. The counting pass (`find`) still
  walks them, which costs time and loads the file server. List them with
  `findmnt -rn -o TARGET,FSTYPE,OPTIONS | grep -v seclabel` and leave
  top-level ones out of the path list.
- **Keeps what is on disk.** A label that was wrong to begin with (for example
  `user_tmp_t` on a file moved from `/tmp`) gets proposed for preservation too.
  Review before applying, and don't run it on OS paths such as `/etc` or `/usr`,
  where the relabel fixing a mismatch is usually what you want.
- Paths containing tabs, newlines or single quotes are not supported.
