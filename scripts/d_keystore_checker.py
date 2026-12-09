#!/usr/bin/env python3
"""(d) Keystore permission / secret-handling checker.

Scans a keystore directory tree for secret-exposure defects:
  R1  a secret-bearing file must have mode 0600 or stricter (0400 ok;
      0700 is NOT — owner-execute is more permissive than 0600);
  R2  a directory holding a secret-bearing file must not be group/world
      writable (an attacker could replace the key); the scan ROOT itself
      is checked too;
  R3  a backup/copy of a secret file (.bak/.old/~, or identical content
      under a second path) is a defect — rotated keys must be destroyed,
      not archived;
  R4  secret material inside a non-secret file (log, config comment,
      README) is a defect;
  R5  a symlink pointing at a secret-bearing file is a defect (a second
      path to the secret that permission checks may miss); directory
      symlinks are FOLLOWED (cycle-guarded) so a secret behind one is
      still found;
  R6  a scan root that does not exist is a finding (scan-root-missing),
      never a clean pass.

A file counts as secret-bearing when its NAME matches a key/seed/token
pattern or its CONTENT matches a secret pattern (PEM private-key header,
a postfiatd secret SECTION `[validation_seed]` / `[validator_token]` /
`[node_seed]`, or a `validation_seed =` assignment in a config file).
Public files (.pub) are not secret-bearing by name — a public key file
is not a secret — but their content can still make them secret-bearing
(a PEM private key inside a .pub file). A stray `validation_seed =`
assignment in a NON-config file (a log line) is R4, not R1: the defect
is the leak, not the file's mode. The distinction is the section header:
postfiatd declares secrets by section (`[validation_seed]` followed by
the seed on the next line); a log line mentioning the assignment is a
leak of secret material into a non-secret file.

The script builds two SYNTHETIC fixture keystores in a temp directory
(never real keys, never the live checkout, never the user's files):
  * dirty:  7 planted defects — the checker must find exactly 7;
  * clean:  the same layout with every defect fixed — 0 defects.
Exit 0 iff both fixtures produce their exact expected counts and every
planted defect kind is present in the dirty report.

Usage: python3 d_keystore_checker.py [--scan PATH]
  With --scan, the checker also scans the given directory and prints its
  defect list (exit code is still decided by the fixture gates only, so a
  scan of a dirty tree does not fail the audit — it is a report).
"""
import hashlib
import os
import re
import stat
import sys
import tempfile

PASS = 0
FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print("PASS  %s %s" % (name, detail))
    else:
        FAIL += 1
        print("FAIL  %s %s" % (name, detail))
    return ok


NAME_SECRET = re.compile(r"(key|seed|token|secret|manifest)", re.I)
PEM_HEADER = re.compile(r"-----BEGIN (?:.* )?PRIVATE KEY-----")
SECTION_SECRET = re.compile(
    r"^\s*\[(validation_seed|validator_token|node_seed)\]", re.M | re.I)
CONTENT_SECRET = re.compile(
    r"-----BEGIN (?:.* )?PRIVATE KEY-----|TEST-SECRET:|validation_seed\s*=")


def is_secret_bearing(path, content):
    """A file is secret-bearing (R1/R2/R3 apply) when its NAME says key/
    seed/token/secret/manifest, its content is a PEM private key, or its
    content declares a postfiatd secret section. A .pub file is NOT
    secret-bearing by name (a public key is not a secret) — only its
    content can make it one. Secret markers inside an otherwise ordinary
    file (a log line) are R4, not R1: the defect is the leak, not the
    file's mode."""
    base = os.path.basename(path)
    name_secret = bool(NAME_SECRET.search(base)) and not base.lower().endswith(".pub")
    return name_secret or bool(PEM_HEADER.search(content)) or \
        bool(SECTION_SECRET.search(content))


def _check_file(p, content, defects, secret_hashes):
    """R1/R3/R4 for one regular file. Returns nothing; appends defects."""
    mode = stat.S_IMODE(os.stat(p).st_mode)
    secret = is_secret_bearing(p, content)
    if secret:
        # R1: 0600 or stricter only — any group/other bit OR owner-execute
        # (0700) is a defect.
        if mode & 0o177:
            defects.append({"kind": "secret-too-open", "path": p,
                            "detail": "mode 0o%03o (want 0600 or stricter)"
                            % mode})
        is_backup = bool(re.search(r"\.(bak|old|orig|~)$", os.path.basename(p))
                         or "~" in os.path.basename(p))
        if is_backup:
            # One defect per archived copy: do not also count it as a
            # duplicate of the live key.
            defects.append({"kind": "secret-backup-copy", "path": p,
                            "detail": "archived copy of a secret"})
        else:
            h = hashlib.sha256(content.encode()).hexdigest()
            if h in secret_hashes:
                defects.append({"kind": "secret-duplicate", "path": p,
                                "detail": "same secret content as %s"
                                % secret_hashes[h]})
            else:
                secret_hashes[h] = p
    elif CONTENT_SECRET.search(content):
        defects.append({"kind": "secret-in-nonsecret-file", "path": p,
                        "detail": "secret material inside a non-secret file"})


def scan_keystore(root):
    """Return a list of defect dicts: {kind, path, detail}."""
    if not os.path.exists(root):
        # R6: a missing scan root is a finding, never a clean pass.
        return [{"kind": "scan-root-missing", "path": root,
                 "detail": "scan root does not exist"}]
    defects = []
    secret_hashes = {}
    seen_dirs = set()
    seen_files = set()
    # Explicit stack walk (not os.walk): directory symlinks are FOLLOWED
    # (cycle-guarded by seen_dirs) and the scan root's own mode is checked.
    stack = [root]
    while stack:
        d = stack.pop()
        rd = os.path.realpath(d)
        if rd in seen_dirs:
            continue
        seen_dirs.add(rd)
        # R2 applies to the scan root itself as well as every subdir.
        try:
            mode = stat.S_IMODE(os.stat(d).st_mode)
        except OSError:
            continue
        if mode & 0o022:
            defects.append({"kind": "world-writable-dir", "path": d,
                            "detail": "mode 0o%03o" % mode})
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            p = entry.path
            try:
                if entry.is_dir(follow_symlinks=True):
                    stack.append(p)
                elif entry.is_symlink():
                    # R5: a symlink to a secret-bearing file.
                    target = os.path.realpath(p)
                    if os.path.exists(target):
                        try:
                            with open(target, "rb") as fh:
                                tcontent = fh.read().decode("utf-8", "replace")
                            if is_secret_bearing(target, tcontent):
                                defects.append({"kind": "symlink-to-secret",
                                                "path": p,
                                                "detail": "points at %s" % target})
                        except OSError:
                            pass
                elif entry.is_file(follow_symlinks=False):
                    rp = os.path.realpath(p)
                    if rp in seen_files:
                        continue
                    seen_files.add(rp)
                    try:
                        with open(p, "rb") as fh:
                            content = fh.read().decode("utf-8", "replace")
                    except OSError:
                        continue
                    _check_file(p, content, defects, secret_hashes)
            except OSError:
                continue
    return defects


def write(path, content, mode):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(content)
    os.chmod(path, mode)


def build_fixture(root, dirty):
    """Synthetic keystore. `dirty` plants 7 defects; clean plants none."""
    ks = os.path.join(root, "keystore")
    os.makedirs(ks, exist_ok=True)
    os.chmod(ks, 0o700)
    write(os.path.join(ks, "validator.key"),
          "TEST-SECRET: sTESTvalidator00000000000000001\n", 0o600)
    write(os.path.join(ks, "validator.pub"),
          "TEST-PUBLIC: nTESTvalidatorpublickey0000001\n", 0o644)
    write(os.path.join(ks, "README.md"), "# test keystore (fixture)\n", 0o644)
    write(os.path.join(ks, "old", "master.key"),
          "TEST-SECRET: sTESTmaster00000000000000000001\n", 0o600)
    if dirty:
        write(os.path.join(ks, "node.key"),
              "TEST-SECRET: sTESTnode000000000000000000001\n", 0o644)
        write(os.path.join(ks, "backup", "validator.key.bak"),
              "TEST-SECRET: sTESTvalidator00000000000000001\n", 0o600)
        write(os.path.join(ks, "logs", "startup.log"),
              "2026-12-09 started with validation_seed = sTESTleakedseed0001\n",
              0o644)
        write(os.path.join(ks, "shared.key"),
              "TEST-SECRET: sTESTshared0000000000000000001\n", 0o660)
        write(os.path.join(ks, "world.key"),
              "TEST-SECRET: sTESTworld000000000000000000001\n", 0o666)
        os.symlink(os.path.join(ks, "validator.key"),
                   os.path.join(ks, "link.key"))
        keys_dir = os.path.join(ks, "keys")
        os.makedirs(keys_dir, exist_ok=True)
        write(os.path.join(keys_dir, "a.key"),
              "TEST-SECRET: sTESTaaa00000000000000000000001\n", 0o600)
        os.chmod(keys_dir, 0o777)
    else:
        write(os.path.join(ks, "node.key"),
              "TEST-SECRET: sTESTnode000000000000000000001\n", 0o600)
        write(os.path.join(ks, "logs", "startup.log"),
              "2026-12-09 started cleanly\n", 0o644)
        write(os.path.join(ks, "shared.key"),
              "TEST-SECRET: sTESTshared0000000000000000001\n", 0o600)
        write(os.path.join(ks, "world.key"),
              "TEST-SECRET: sTESTworld000000000000000000001\n", 0o600)
        keys_dir = os.path.join(ks, "keys")
        os.makedirs(keys_dir, exist_ok=True)
        write(os.path.join(keys_dir, "a.key"),
              "TEST-SECRET: sTESTaaa00000000000000000000001\n", 0o600)
        os.chmod(keys_dir, 0o700)
    # makedirs inherits the process umask (007 here -> 0770 dirs), which R2
    # would flag as group-writable. Normalise every directory to 0755
    # except the deliberately world-writable keys/ dir in the dirty fixture.
    for dirpath, dirnames, _ in os.walk(ks):
        for d in dirnames:
            p = os.path.join(dirpath, d)
            if os.path.islink(p):
                continue
            os.chmod(p, 0o777 if (dirty and d == "keys") else 0o755)
    os.chmod(ks, 0o700)
    return ks


print("d_keystore_checker: keystore permission / secret-handling checker")
print("fixtures are SYNTHETIC (TEST-SECRET markers), never real keys")

tmp = tempfile.mkdtemp(prefix="keystore-audit-")
dirty_root = build_fixture(os.path.join(tmp, "dirty"), dirty=True)
clean_root = build_fixture(os.path.join(tmp, "clean"), dirty=False)

dirty = scan_keystore(dirty_root)
print("== dirty fixture: %d defects found ==" % len(dirty))
for d in sorted(dirty, key=lambda x: (x["kind"], x["path"])):
    print("DEFECT  %-24s %s (%s)" % (d["kind"], d["path"], d["detail"]))
kinds = sorted(set(d["kind"] for d in dirty))
check("dirty fixture defect count", len(dirty) == 7, "%d defects (want 7)" % len(dirty))
for want in ("secret-too-open", "secret-backup-copy", "secret-in-nonsecret-file",
             "symlink-to-secret", "world-writable-dir"):
    check("dirty fixture contains %s" % want, want in kinds, "kinds: %s" % ",".join(kinds))
check("dirty fixture flags 3 too-open secrets",
      sum(1 for d in dirty if d["kind"] == "secret-too-open") == 3,
      "node.key 0644, shared.key 0660, world.key 0666")
check("dirty fixture flags the backup copy as duplicate or backup",
      any(d["kind"] in ("secret-backup-copy", "secret-duplicate") for d in dirty),
      "validator.key.bak")

clean = scan_keystore(clean_root)
print("== clean fixture: %d defects found ==" % len(clean))
for d in clean:
    print("DEFECT  %-24s %s (%s)" % (d["kind"], d["path"], d["detail"]))
check("clean fixture has 0 defects", len(clean) == 0, "%d defects" % len(clean))

# Regression fixtures: one per checker gap found in review round 1.
# Each builds a minimal tree in the temp dir and asserts the scanner's
# verdict. (Paths are random temp dirs; only the verdicts are gated.)
print("== regression fixtures (review round 1) ==")
reg = os.path.join(tmp, "regression")
os.makedirs(reg, exist_ok=True)
# 1. Scan root itself 0777 holding a secret -> the ROOT is flagged (R2).
r1 = os.path.join(reg, "case1")
os.makedirs(r1)
os.chmod(r1, 0o777)
write(os.path.join(r1, "validator.key"), "TEST-SECRET: sTESTreg1\n", 0o600)
found = scan_keystore(r1)
check("regression: scan root 0777 is flagged",
      any(d["kind"] == "world-writable-dir" and d["path"] == r1 for d in found),
      "%d defects" % len(found))
# 2. postfiatd.cfg 0644 with a [validation_seed] section -> secret-bearing
# (section syntax), so its mode is a defect (R1).
r2 = os.path.join(reg, "case2")
os.makedirs(r2)
os.chmod(r2, 0o700)
write(os.path.join(r2, "postfiatd.cfg"),
      "[validation_seed]\nsTESTseed00000000000000000000001\n", 0o644)
found = scan_keystore(r2)
check("regression: postfiatd.cfg [validation_seed] 0644 is flagged",
      any(d["kind"] == "secret-too-open" for d in found),
      "%d defects" % len(found))
# 3. Directory symlink to a secret dir (real dir OUTSIDE the scanned root)
# -> the symlink is followed and the secret behind it is found (R5/R1).
real3 = os.path.join(reg, "case3-real")
os.makedirs(real3)
os.chmod(real3, 0o700)
write(os.path.join(real3, "secret.key"), "TEST-SECRET: sTESTreg3\n", 0o644)
r3 = os.path.join(reg, "case3")
os.makedirs(r3)
os.chmod(r3, 0o700)
os.symlink(real3, os.path.join(r3, "linkdir"))
found = scan_keystore(r3)
check("regression: directory symlink to secret dir is followed",
      any(d["kind"] == "secret-too-open" for d in found),
      "%d defects" % len(found))
# 4. Nonexistent scan root -> a finding, never a clean pass (R6).
found = scan_keystore(os.path.join(reg, "no-such-dir"))
check("regression: nonexistent root is a finding",
      len(found) == 1 and found[0]["kind"] == "scan-root-missing",
      "%d defects" % len(found))
# 5. Public-only validator-key.pub 0644 -> 0 defects (no false positive).
r5 = os.path.join(reg, "case5")
os.makedirs(r5)
os.chmod(r5, 0o700)
write(os.path.join(r5, "validator-key.pub"), "TEST-PUBLIC: nTESTpublic\n", 0o644)
found = scan_keystore(r5)
check("regression: public-only .pub file is not flagged",
      len(found) == 0, "%d defects" % len(found))
# 6. Secret file 0700 -> flagged (0600 or stricter; 0700 is not) (R1).
r6 = os.path.join(reg, "case6")
os.makedirs(r6)
os.chmod(r6, 0o700)
write(os.path.join(r6, "validator.key"), "TEST-SECRET: sTESTreg6\n", 0o700)
found = scan_keystore(r6)
check("regression: secret file 0700 is flagged",
      any(d["kind"] == "secret-too-open" for d in found),
      "%d defects" % len(found))

# Optional scan of a user-supplied path (report only; never gates the audit).
if "--scan" in sys.argv:
    idx = sys.argv.index("--scan")
    if idx + 1 < len(sys.argv):
        target = sys.argv[idx + 1]
        found = scan_keystore(target)
        print("== --scan %s: %d defects ==" % (target, len(found)))
        for d in sorted(found, key=lambda x: (x["kind"], x["path"])):
            print("DEFECT  %-24s %s (%s)" % (d["kind"], d["path"], d["detail"]))

print("d_keystore_checker: %d passed, %d failed" % (PASS, FAIL))
print("RESULT: %s" % ("PASS" if FAIL == 0 else "FAIL"))
sys.exit(0 if FAIL == 0 else 1)
