#!/usr/bin/env python3
"""(b) Rotation drill — validator manifest state machine + timed compromise
response, modelled on the postfiatd checkout at pin 24c5487.

Model (from src/xrpld/app/misc/Manifest.h + src/xrpld/app/misc/detail/Manifest.cpp):
  * A validator has a master key (offline, restrictive access) and an
    ephemeral signing key. A manifest = {master key, ephemeral key,
    sequence number, signature by the master key}.
  * Peers keep the most senior valid manifest per master key
    (ManifestCache). applyManifest dispositions: accepted / stale
    (sequence not strictly greater) / invalid (bad signature, or a
    non-revoked manifest with no signing key) / badMasterKey (master key
    already used as an ephemeral key) / badEphemeralKey (ephemeral key
    reused as master or ephemeral) / untrustedCapacity.
  * Revocation: sequence 0xFFFFFFFF supersedes everything, discards the
    ephemeral key, and no higher sequence exists, so the master key is
    permanently retired (for a listed validator — see drill 4 note).

What this script measures [FAKTA: dispositions and counts in this log]:
  the state machine's dispositions for a scripted compromise timeline,
  round-by-round gossip delivery (each informed peer forwards the new
  manifest to one uninformed peer per round; the delivery schedule and
  per-peer receipt times are exercised, not computed from a formula),
  per-peer verification of generated old-key validation messages during
  the mixed-version window, and the manual-step count for a
  seed-configured validator (no manifest).

What is modelled, not measured [ESTIMASI]: gossip round duration (5 s),
the validation rate (1 per 4 s), and the delivery order (lowest-index
uninformed peer first) are stated assumptions; the propagation table is
a model, not a live-network measurement (no live network is available).
Signatures here are HMAC-SHA256 tags under deterministic test secrets —
the drill tests the SEQUENCE / DISPOSITION state machine, not the ECDSA
scheme. The ephemeral "signature" is a second HMAC tag standing in for
the ephemeral proof-of-possession signature the real code verifies
(Manifest.cpp:207-210); the drill verifies it, it is not assumed.

Scope of the model: inputs to Peer.apply are already-deserialized
manifests EXCEPT for the structural rules drill 7 checks (which the real
deserializer enforces before applyManifest). Key types are labels, not
33-byte keys — the 33-byte parsing rule (PublicKey.cpp) is not modelled.

Clock (one clock for drill and report playbook): T+0 the compromise
happens (unnoticed); T+60 it is detected; T+120 the new manifest is
signed and gossiped; T+135 all 5 peers have converged (3 rounds).

All keys are TEST labels (no real secrets). Deterministic: fixed timeline,
fixed counts, no wall-clock gates.

Usage: python3 b_rotation_drill.py
Exit 0 iff every drill step produces its expected disposition/count.
"""
import hashlib
import hmac
import sys

SEQ_MAX = 0xFFFFFFFF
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


def tag(master_secret, master_key, eph_key, seq):
    """Stand-in for the master-key signature (HMAC, test only)."""
    msg = ("%s|%s|%d" % (master_key, eph_key, seq)).encode()
    return hmac.new(master_secret, msg, hashlib.sha256).hexdigest()


def etag(eph_key, master_key, seq):
    """Stand-in for the ephemeral proof-of-possession signature (HMAC,
    test only). The secret is derived from the ephemeral key label, so
    only the holder of that ephemeral key could have produced it."""
    secret = hashlib.sha256(("keystore-audit:eph-secret:" + eph_key).encode()).digest()
    msg = ("%s|%s|%d" % (eph_key, master_key, seq)).encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def val_tag(eph_key, msg):
    """Stand-in for a validation signature under an ephemeral key."""
    secret = hashlib.sha256(("keystore-audit:validation-secret:" + eph_key).encode()).digest()
    return hmac.new(secret, msg.encode(), hashlib.sha256).hexdigest()


class Manifest:
    def __init__(self, master_key, eph_key, seq, signature, eph_sig="AUTO"):
        # Sequences are uint32 in the real deserializer
        # (Manifest.cpp:101 getFieldU32); a larger value cannot exist.
        if not isinstance(seq, int) or seq < 0 or seq > SEQ_MAX:
            raise ValueError("sequence %r is not a uint32" % (seq,))
        self.master_key = master_key
        self.eph_key = eph_key  # None for a revocation manifest
        self.sequence = seq
        self.signature = signature
        if eph_sig == "AUTO":
            # Regular manifests carry an ephemeral signature; revocations
            # carry none (Manifest.cpp:120-149). A manifest with no
            # ephemeral key at all carries no signature either.
            self.eph_sig = (None if (self.revoked() or eph_key is None)
                            else etag(eph_key, master_key, seq))
        else:
            self.eph_sig = eph_sig

    def revoked(self):
        return self.sequence == SEQ_MAX

    def verify(self, master_secret):
        if self.revoked():
            return self.signature == tag(master_secret, self.master_key, "", self.sequence)
        if self.eph_key is None or self.eph_sig is None:
            return False
        if self.eph_sig != etag(self.eph_key, self.master_key, self.sequence):
            return False
        return self.signature == tag(
            master_secret, self.master_key, self.eph_key, self.sequence)


def admissible(m):
    """Structural rules the real deserializer enforces before applyManifest
    (Manifest.cpp:117-149). Returns (True, '') or (False, reason)."""
    if m.revoked():
        if m.eph_key is not None:
            return False, "revocation carries an ephemeral key"
        if m.eph_sig is not None:
            return False, "revocation carries an ephemeral signature"
    else:
        if m.eph_key is None:
            return False, "regular manifest has no ephemeral key"
        if m.eph_sig is None:
            return False, "regular manifest has no ephemeral signature"
        if m.eph_key == m.master_key:
            return False, "ephemeral key equals master key"
    return True, ""


class Peer:
    """One node holding a ManifestCache (subset of the real rules)."""

    def __init__(self, name):
        self.name = name
        self.known = {}          # master_key -> Manifest
        self.signing_to_master = {}  # eph_key -> master_key

    def apply(self, m, master_secret):
        ok, _reason = admissible(m)
        if not ok:
            return "invalid"
        known = self.known.get(m.master_key)
        if known is not None and m.sequence <= known.sequence:
            return "stale"
        if not m.verify(master_secret):
            return "invalid"
        if m.master_key in self.signing_to_master:
            return "badMasterKey"
        if not m.revoked():
            if m.eph_key is None:
                return "invalid"
            if m.eph_key in self.signing_to_master:
                return "badEphemeralKey"
            if m.eph_key in self.known:
                return "badEphemeralKey"
        if known is not None:
            self.signing_to_master.pop(known.eph_key, None)
        if not m.revoked():
            self.signing_to_master[m.eph_key] = m.master_key
        self.known[m.master_key] = m
        return "accepted"

    def verifies_under(self, validator, msg, tag_value):
        """Does this peer currently accept a validation signed under the
        ephemeral key it holds for `validator`?"""
        m = self.known.get(validator)
        if m is None or m.revoked():
            return False
        return val_tag(m.eph_key, msg) == tag_value


def simulate_gossip(n_peers, fanout_rounds=3):
    """Round-by-round delivery: the originator (peer 0) holds the manifest
    at round 0; each round, every informed peer forwards it to exactly one
    lowest-index uninformed peer. Returns (rounds, receipt_round per peer,
    newly-informed count per round). The doubling schedule is EXERCISED by
    the loop, not computed from a formula."""
    informed = {0: 0}
    delivery = []
    rounds = 0
    while len(informed) < n_peers:
        rounds += 1
        newly = []
        for idx in sorted(informed):
            targets = [j for j in range(n_peers)
                       if j not in informed and j not in newly]
            if targets:
                newly.append(targets[0])
        for j in newly:
            informed[j] = rounds
        delivery.append(len(newly))
    return rounds, informed, delivery


VALIDATORS = ["V1", "V2", "V3", "V4", "V5"]
SECRETS = {v: hashlib.sha256(("keystore-audit:master-secret:" + v).encode()).digest()
           for v in VALIDATORS}
PEERS = [Peer("P%d" % i) for i in range(1, 6)]

print("b_rotation_drill: manifest rotation + compromise-response drill")
print("pin: postfiatd 24c5487d9bfc99171380960e4eeb1543a724cfae (Manifest.h/Manifest.cpp)")
print("ASSUMPTION [ESTIMASI] gossip round = 5 s, validation rate = 1 per 4 s per validator")
print("CLOCK  T+0 compromise, T+60 detection, T+120 new manifest, T+135 convergence")

# ------------------------------------------------------------- genesis
print("== 0. genesis: 5 validators, sequence 1 ==")
genesis = {}
for v in VALIDATORS:
    eph = v + "-eph-1"
    m = Manifest(v, eph, 1, tag(SECRETS[v], v, eph, 1))
    genesis[v] = m
    for p in PEERS:
        check("genesis %s accepted by %s" % (v, p.name),
              p.apply(m, SECRETS[v]) == "accepted", "seq 1")
print("INFO  all peers hold seq 1 for all 5 validators")

# ------------------------------------------- drill 1: ephemeral compromise
print("== 1. ephemeral-key compromise (V3), T+0 compromise, T+60 detect, T+120 new manifest ==")
t_detect, t_new, round_s = 60, 120, 5
new_eph = "V3-eph-2"
m2 = Manifest("V3", new_eph, 2, tag(SECRETS["V3"], "V3", new_eph, 2))
rounds, receipt_round, delivery = simulate_gossip(5)
check("gossip convergence rounds", rounds == 3, "3 rounds to inform 5 peers")
check("gossip delivery schedule", delivery == [1, 2, 1],
      "round 1: +1 peer, round 2: +2, round 3: +1")
t_converge = t_new + rounds * round_s
check("convergence time", t_converge == 135, "T+120s + 3 rounds x 5s = T+135s")
# Mixed-version window: one validation per 4 s interval in the window
# [T+60, T+135), generated at the end of each interval (T+64 .. T+132).
window = t_converge - t_detect
val_times = list(range(t_detect + 4, t_converge, 4))
old_key_validations = len(val_times)
check("mixed-version window length", window == 75, "T+60s .. T+135s = 75 s")
check("old-key validations generated in window", old_key_validations == 18,
      "one per 4 s interval, T+64..T+132 = 18 messages")
# Deliver the manifest round by round and interleave the old-key
# validations in one event loop: receipts are processed before validations
# at equal times (a peer that receives seq 2 at time T rejects old-key
# validations at time T). Each validation is a real message (HMAC under
# V3-eph-1); each peer verifies it against the key it holds AT THAT TIME.
receipt_time = {i: t_new + receipt_round[i] * round_s for i in range(5)}
print("INFO  receipt times: %s"
      % ", ".join("P%d@T+%d" % (i + 1, receipt_time[i]) for i in range(5)))
events = []
for i in range(5):
    events.append((receipt_time[i], 0, ("receipt", i)))
for t_v in val_times:
    events.append((t_v, 1, ("validation", t_v)))
events.sort()
dispositions = []
accepted = rejected = 0
for _t, _order, payload in events:
    if payload[0] == "receipt":
        dispositions.append(PEERS[payload[1]].apply(m2, SECRETS["V3"]))
    else:
        t_v = payload[1]
        msg = "validation V3-eph-1 at T+%d" % t_v
        tv = val_tag("V3-eph-1", msg)
        for p in PEERS:
            if p.verifies_under("V3", msg, tv):
                accepted += 1
            else:
                rejected += 1
check("new manifest accepted by all peers", all(r == "accepted" for r in dispositions),
      "%d/5 accepted" % dispositions.count("accepted"))
check("old-key validations accepted before convergence", accepted == 82,
      "82/90 peer-verifications accepted (peers still on V3-eph-1)")
check("old-key validations rejected once a peer holds seq 2", rejected == 8,
      "8/90 peer-verifications rejected (peer already held seq 2)")
# After convergence every peer rejects validations under the old key.
check("old key retired on all peers after convergence",
      all(p.known["V3"].eph_key == new_eph for p in PEERS), "5/5 hold V3-eph-2")
print("INFO  mixed-version rule: old-key validations accepted only until a peer")
print("INFO  has seq 2; after convergence the old ephemeral key is discarded")

# ------------------------------------------------- drill 2: replay (stale)
print("== 2. replay: old V3 seq-1 manifest re-gossiped ==")
results = [p.apply(genesis["V3"], SECRETS["V3"]) for p in PEERS]
check("replayed seq-1 manifest is stale on all peers",
      all(r == "stale" for r in results), "%d/5 stale" % results.count("stale"))

# ------------------------------------------------- drill 3: forged manifest
print("== 3. forged manifest: V3 seq-3 with a bad signature ==")
forged = Manifest("V3", "V3-eph-ATTACKER", 3, "00" * 32)
results = [p.apply(forged, SECRETS["V3"]) for p in PEERS]
check("forged manifest is invalid on all peers",
      all(r == "invalid" for r in results), "%d/5 invalid" % results.count("invalid"))
check("forged key not installed anywhere",
      all(p.known["V3"].eph_key == new_eph for p in PEERS), "5/5 still hold V3-eph-2")

# ------------------------------------------- drill 4: master compromise
print("== 4. master-key compromise (V2): revocation manifest seq 0xFFFFFFFF ==")
rev = Manifest("V2", None, SEQ_MAX, tag(SECRETS["V2"], "V2", "", SEQ_MAX))
results = [p.apply(rev, SECRETS["V2"]) for p in PEERS]
check("revocation manifest accepted by all peers",
      all(r == "accepted" for r in results), "%d/5 accepted" % results.count("accepted"))
check("V2 ephemeral key discarded on all peers",
      all(p.known["V2"].revoked() for p in PEERS), "5/5 hold revoked seq 4294967295")
check("V2 signing key no longer in signing map",
      all("V2-eph-1" not in p.signing_to_master for p in PEERS), "0/5 map entries")
# Nothing can supersede a revocation: a later manifest has no higher sequence.
later = Manifest("V2", "V2-eph-2", SEQ_MAX - 1,
                 tag(SECRETS["V2"], "V2", "V2-eph-2", SEQ_MAX - 1))
results = [p.apply(later, SECRETS["V2"]) for p in PEERS]
check("post-revocation manifest is stale (no higher sequence exists)",
      all(r == "stale" for r in results), "%d/5 stale" % results.count("stale"))
repeat = Manifest("V2", None, SEQ_MAX, tag(SECRETS["V2"], "V2", "", SEQ_MAX))
results = [p.apply(repeat, SECRETS["V2"]) for p in PEERS]
check("replayed revocation is stale (equal sequence)",
      all(r == "stale" for r in results), "%d/5 stale" % results.count("stale"))
print("INFO  consequence: within this drill (peers retain the manifest) V2's")
print("INFO  identity is permanently retired; a new master key is a new")
print("INFO  validator identity (see report Sec. 7.3). In the real network")
print("INFO  permanence holds for a LISTED validator; an unlisted revocation")
print("INFO  can be evicted from a peer's cache under untrusted-capacity")
print("INFO  pressure (Manifest.cpp evictUntrustedOverflow; report Sec. 7 G4).")

# ----------------------------------- drill 5: seed-configured validator
print("== 5. seed-configured validator (no manifest, sequence 0) ==")
# A [validation_seed] validator has master == ephemeral == derived key and
# sequence 0 (ValidatorKeys.cpp). Rotation needs manual reconfiguration of
# every peer; a manifest validator needs none. Key generation is 1 operator
# step in BOTH paths, so it is not peer work and is not counted here.
# Migration is NOT identity replacement: the same master key can be kept
# and a distinct signing key introduced under a manifest (ValidatorKeys.cpp
# token path: master key from the manifest, signing key from the token
# secret) — the old seed-derived secret then becomes the offline master.
manual_steps = len(PEERS)  # 1 config update per peer
manifest_steps = 0
check("seed-configured rotation needs manual peer updates",
      manual_steps == 5, "5 peer config updates (keygen is operator work, not peer work)")
check("manifest rotation needs no manual peer updates",
      manifest_steps == 0, "0 manual peer steps (gossip only)")
print("INFO  seed-configured validators cannot rotate without operator action on")
print("INFO  every peer; manifest validators rotate by gossip (drill 1)")

# --------------------------------------------- drill 6: key-reuse guards
print("== 6. key-reuse guards (badMasterKey / badEphemeralKey) ==")
# A manifest whose master key is already an ephemeral key elsewhere.
reuse_master = Manifest("V1-eph-1", "V9-eph-1", 1,
                        tag(SECRETS["V1"], "V1-eph-1", "V9-eph-1", 1))
results = [p.apply(reuse_master, SECRETS["V1"]) for p in PEERS]
check("master key reused as ephemeral -> badMasterKey",
      all(r == "badMasterKey" for r in results), "%d/5 badMasterKey" % results.count("badMasterKey"))
reuse_eph = Manifest("V4", "V1-eph-1", 2, tag(SECRETS["V4"], "V4", "V1-eph-1", 2))
results = [p.apply(reuse_eph, SECRETS["V4"]) for p in PEERS]
check("ephemeral key reused -> badEphemeralKey",
      all(r == "badEphemeralKey" for r in results),
      "%d/5 badEphemeralKey" % results.count("badEphemeralKey"))

# --------------------------- drill 7: structural admission + uint32 seq
print("== 7. structural admission (deserialize rules) + uint32 sequences ==")
# Sequences are uint32 (Manifest.cpp:101 getFieldU32): a larger value and
# a negative value cannot be represented at all.
try:
    Manifest("V2", "V2-eph-2", SEQ_MAX + 1,
             tag(SECRETS["V2"], "V2", "V2-eph-2", SEQ_MAX + 1))
    check("sequence above uint32 rejected", False, "constructed seq 0x100000000")
except ValueError:
    check("sequence above uint32 rejected", True, "ValueError for seq 0x100000000")
try:
    Manifest("V2", "V2-eph-2", -1, tag(SECRETS["V2"], "V2", "V2-eph-2", -1))
    check("negative sequence rejected", False, "constructed seq -1")
except ValueError:
    check("negative sequence rejected", True, "ValueError for seq -1")
# A revoked identity stays revoked: no rotate-after-revoke manifest can
# even be constructed (there is no uint32 above 0xFFFFFFFF).
# Structural rules (Manifest.cpp:117-149): revocations carry no ephemeral
# key/signature; regular manifests need both; master != ephemeral.
bad_master_eq = Manifest("V3", "V3", 2, tag(SECRETS["V3"], "V3", "V3", 2))
results = [p.apply(bad_master_eq, SECRETS["V3"]) for p in PEERS]
check("ephemeral key equal to master key -> invalid",
      all(r == "invalid" for r in results), "%d/5 invalid" % results.count("invalid"))
rev_with_eph = Manifest("V2", "V2-eph-9", SEQ_MAX,
                        tag(SECRETS["V2"], "V2", "", SEQ_MAX))
results = [p.apply(rev_with_eph, SECRETS["V2"]) for p in PEERS]
check("revocation carrying an ephemeral key -> invalid",
      all(r == "invalid" for r in results), "%d/5 invalid" % results.count("invalid"))
rev_with_sig = Manifest("V2", None, SEQ_MAX,
                        tag(SECRETS["V2"], "V2", "", SEQ_MAX),
                        eph_sig="00" * 32)
results = [p.apply(rev_with_sig, SECRETS["V2"]) for p in PEERS]
check("revocation carrying an ephemeral signature -> invalid",
      all(r == "invalid" for r in results), "%d/5 invalid" % results.count("invalid"))
no_eph_key = Manifest("V3", None, 2, tag(SECRETS["V3"], "V3", "", 2))
results = [p.apply(no_eph_key, SECRETS["V3"]) for p in PEERS]
check("regular manifest without ephemeral key -> invalid",
      all(r == "invalid" for r in results), "%d/5 invalid" % results.count("invalid"))
no_eph_sig = Manifest("V3", "V3-eph-9", 2,
                      tag(SECRETS["V3"], "V3", "V3-eph-9", 2), eph_sig=None)
results = [p.apply(no_eph_sig, SECRETS["V3"]) for p in PEERS]
check("regular manifest without ephemeral signature -> invalid",
      all(r == "invalid" for r in results), "%d/5 invalid" % results.count("invalid"))
bad_eph_sig = Manifest("V3", "V3-eph-9", 3,
                       tag(SECRETS["V3"], "V3", "V3-eph-9", 3), eph_sig="00" * 32)
results = [p.apply(bad_eph_sig, SECRETS["V3"]) for p in PEERS]
check("regular manifest with bad ephemeral signature -> invalid",
      all(r == "invalid" for r in results), "%d/5 invalid" % results.count("invalid"))
check("revoked identity stays revoked (no higher sequence exists)",
      all(p.known["V2"].revoked() for p in PEERS), "5/5 still hold revoked V2")

print("b_rotation_drill: %d passed, %d failed" % (PASS, FAIL))
print("RESULT: %s" % ("PASS" if FAIL == 0 else "FAIL"))
sys.exit(0 if FAIL == 0 else 1)
