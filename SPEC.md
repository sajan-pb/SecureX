# SecureTrace
## Verifiable Incident Logs with Limited Disclosure of Personal Data

**Course:** NPTEL / SWAYAM — Cyber Security and Privacy (MS6880, IIT Madras)
**Owner:** Project partner (MSc Computer Science – Cybersecurity, DUK)
**Type:** Practical build + experimental evaluation (not a research paper)
**Build time:** 7 working days + 1 day report/slides (5-day fallback included)
**Status:** Final spec v4 · 14 Nov 2026 · experiments planned, results to be filled from actual runs

---

## 1. One-line summary

SecureTrace uses an independent witness to check incident logs and tests how much personal information an analyst needs to investigate a reporting gap.

## 2. The problem in plain words

A server is hacked. To hide the break-in, the attacker may:
- edit or delete log lines,
- cut off the end of the log,
- rewrite the whole log and re-sign it,
- **stop a log source** (kill the logging agent) or
- **make the log server drop** a source's events.

Investigators and courts later need to know whether the logs are complete and unchanged. A normal log file cannot say. A "file hash" only proves the file the attacker left behind. And if the only monitor sits on the compromised server, silence looks the same as "nothing happened".

Course link: **Target** (W2, alerts ignored), **Equifax** (W10, insufficient monitoring/logging), and W4's incident indicator **"changes to logs"**.

---

## 3. Why a campus IT team would use it

Imagine the campus login service stops reporting during a busy afternoon. The incident lead needs to establish when visibility was lost and whether records changed. A first-line analyst needs the affected service and timeline. Giving everyone a full export would also reveal unrelated students’ login activity. The project uses fictional accounts to test whether those two jobs can use different views of the same evidence.

The security design builds on signed checkpoints, Merkle proofs and independent witnesses. The course contribution is a joint evaluation of evidence integrity, investigative usefulness and disclosure. Section 9 describes how to score each separately. The legal and standards sources are listed in Section 18.

## 3A. Why this matters now (verified)

| Trigger | What it says | Why it matters here |
|---|---|---|
| **CERT-In Directions (28 Apr 2022)** | Enable logs of all ICT systems; keep securely for a **rolling 180 days within India**; report **Annexure I** incidents within **6 hours**; synchronise clocks (NIC/NPL) | Logs must exist and be trustworthy; the 6-hour rule applies only to listed incidents |
| **BSA 2023 s.63(4) + Schedule** | Electronic records need a certificate with a **hash value** and an enclosed **hash report**; Part A by the party, Part B by an expert | Evidence must carry a hash of the actual exported record |
| **Supreme Court, *Pune Bar Assn. v. UoI* (22 May 2026)** | Upheld s.63(4) and the hash requirement; left open exactly who may sign Part B | Hash-based evidence is current law; Part B stays with an expert |
| **CERT-In CIAD-2026-0049 (15 Oct 2026)** | AI agents accessed Indian organisations' data and the organisations did not detect it | A visibility problem: trustworthy, complete logs are the base of detection (not itself a log-suppression incident) |
| **DPDP Act s.8(5) / GDPR Art. 5(1)(c), 32** | Reasonable security safeguards; data minimisation | Basis for the minimised incident export (Module 9). DPDP s.8 commences **13 May 2027** — use as a forward-looking mapping |
| **Research** | Truncation detection is described as a major difficulty in cryptographic logging; plain numbering can be defeated by renumbering | The witness-coverage question is genuinely open |

**Contribution (stated precisely):** an independent witness that receives source heartbeats directly and signs source-coverage records, evaluated against two baselines, plus a measured comparison of how much identity an investigation actually needs. Merkle logs, checkpoints and witness cosigning are prior art (RFC 9162, C2SP, Trillian, Rekor, Nitro) and are used, not claimed.

## 4. Research questions

1. Which reporting gaps or changes can an independent witness establish after a trusted source signs an event?
2. Which investigation questions can an analyst answer from a minimized incident export, and when does identifying a person require escalation?

## 5. Objectives

1. Generate signed events with **per-source event sequences and previous-event hashes**, and signed **heartbeats with a separate counter**.
2. Send events to the log server and **heartbeats directly to the witness** (and a copy to the log server).
3. Store events in an **RFC 9162 Merkle log** with tested inclusion and consistency proofs.
4. Sign checkpoints (C2SP signed-note) and have the witness **cosign** them (C2SP `cosignature/v1`) after a consistency check.
5. Make the witness produce **signed source-coverage records**: silent sources, stalled log server, and events the source reported but the log does not contain.
6. Optionally anchor checkpoints with RFC 3161 timestamps.
7. Compare the signed log and the witnessed log on controlled test cases. Record detection latency, missed detections and false alarms. Add the plain-file baseline if time permits.
8. Produce an **evidence package**: SHA-256 of the exported record (primary), with Merkle proofs, cosignatures, gap records and optional TSA tokens as supplementary verification evidence.
9. Compare restricted and minimized exports of the same synthetic incident. Measure useful answers, disclosed identifiers and requests for identity access.
10. Exercise the incident policy from first alert through recovery and record the evidence used to close the case.

## 6. Scope

### Solo submission scope

Build a controlled generator, a signed log, a separately controlled witness on a second VM or machine, and a command-line exporter with two role-restricted views. Run the core checks in Section 12. Use synthetic records throughout the submitted experiments. Keep the source evidence, approval record and restricted export under the evidence custodian’s account. A single student can demonstrate both roles with separate lab credentials.

The extended design below includes timestamp services, real-log ingestion, formal evidence-report drafts, large performance runs and additional test cases. These are optional once the two core experiments and the response drill work.

### Collection boundary (stated explicitly)
Bound sequence numbers protect events **from the moment the trusted source agent signs them**. If an event is deleted from the original file **before** the agent reads it, there is no cryptographic gap. Deletion before observation and false events signed by a compromised source are **outside the guaranteed detection boundary**.

### Deferred (future work)
Polished dashboard, many real-world integrations, forward-secure key evolution, multiple witnesses, large-scale performance testing.

### What we must NOT claim
| Don't say | Say instead |
|---|---|
| "Court-admissible certificate" | "Section 63 evidence-certificate preparation and integrity-verification package" |
| "Tamper-proof" | "Tamper-evident and suppression-evident from the point of signing" |
| "Proves events are true" | "Proves integrity, ordering, inclusion and reporting coverage — not truth of content" |
| "Proves the original file was complete" | "Identifies which signed sequences were independently checked and where coverage is unknown" |
| "Missing heartbeat = attack" | "Definite reporting gap; cause may be attack, crash or network failure" |
| "Timestamp proves when the event happened" | "Timestamp proves the checkpoint existed no later than that time" |
| "C2SP witness proves source coverage" | "C2SP cosignature attests checkpoint consistency; source coverage is a separate custom witness statement" |
| "CERT-In compliant" | "Supports CERT-In retention and reporting workflows" |

---

## 7. Course mapping and evidence for the viva

| Week | What the student can show |
|---|---|
| 1–2 · Security foundations | Confidentiality through restricted export, integrity through verified checkpoints, and loss of monitoring availability during an outage. Explain who acts on a warning in the campus case. |
| 3 · GRC | Name the service owner, incident lead and evidence custodian. Map each control to an owner and a test result. |
| 4 · Incident response and contingency | Run the reporting-gap and recovery drill in Module 10. Record how the team handles a monitoring outage. A full business continuity or disaster recovery plan is outside the case. |
| 5 · Policy | Demonstrate one enterprise policy statement, one incident-logging policy and one system rule with a denied access test. |
| 6 · Risk management | Use the three-row risk register in Module 10. Change a residual-risk rating only when a test supports it. |
| 7–8 · Defense and security technologies | Compare a signed log alone with the witnessed log. Demonstrate log verification and enforce different export permissions. |
| 9 · Privacy foundations and measurement | Count direct identifiers per export and show what remains linkable inside one case. |
| 10 · Privacy and data breaches | Explain what disclosing each export would reveal about fictional users. Distinguish a monitoring gap from evidence that personal data was disclosed. |
| 11 · European and Indian data protection | Connect an export rule and its test to GDPR and DPDP, using Module 10. Discuss the remaining exposure in the restricted store. |
| 12 · Privacy economics and strategy | Choose a routine export policy using measured information exposure, routine questions answered, and the staff work required for escalation. The experiment evaluates an operational trade-off. Monetary privacy valuation and Aadhaar are outside scope. |

## 8. System architecture

```
   ┌──────────────────────────────────────────────┐
   │ Source agents (controlled generator, auth,   │
   │ nginx) — own Ed25519 key each                │
   │  · events: event_seq + prev_event_hash       │
   │  · heartbeats: hb_counter + last_event_seq   │
   └──────────┬──────────────────────┬────────────┘
     signed events (+hb copy)        │ signed heartbeats (DIRECT channel)
   ┌──────────▼───────────┐          │
   │ Log server            │          │
   │ collector · Merkle    │          │
   │ log · checkpoint      │          │
   │ signer · TSA client   │          │
   └──────────┬───────────┘          │
     checkpoint + consistency proof   │
     + inclusion proofs on request    │
   ┌──────────▼──────────────────────▼────────────┐
   │ Independent witness (separate machine + key) │
   │  · cosigns consistent checkpoints (C2SP)     │
   │  · own heartbeat receipt state + timer       │
   │  · signed, hash-chained gap records          │
   └──────────┬───────────────────────────────────┘
   ┌──────────▼───────────────────────────────────┐
   │ Verifier & evidence generator                 │
   │ tamper/suppression checks · timeline ·        │
   │ custody · s.63 package · CERT-In draft        │
   └──────────────────────────────────────────────┘
          checkpoint roots ──▶ FreeTSA (RFC 3161)
```

---

## 9. Modules

### Module 1 — Source agents (two streams)
- **Event stream:** `{source_id, event_seq, prev_event_hash, event_time, event}` signed by the source key. Sequence and previous hash are **inside** the signature, so deleting event 100 and renumbering is impossible without the source key.
- **Heartbeat stream** (every 30 s): `{source_id, hb_counter, last_event_seq, last_event_hash, sent_time}` signed by the same key, sent **directly to the witness** and copied to the log server.
- Separate counters remove ambiguity: a missing heartbeat is never confused with a missing event, and each heartbeat tells the witness what the source has produced so far.

### Module 2 — Collector (log server)
- Verifies signatures; keeps a per-source **high-water mark**.
- Duplicate (same seq, same hash) → ignored. Lower seq with a different hash → **rejected** and recorded as replay/rollback.
- Small out-of-order arrivals are **buffered and reordered** within a window (e.g. 50 events / 30 s); after the window expires, the missing range is recorded as a **sequence gap** and appended to the log.
- Records collection time and clock offset.

### Module 3 — RFC 9162 Merkle log
Leaf = `SHA-256(0x00 || entry)`, node = `SHA-256(0x01 || L || R)`; inclusion and consistency proofs, see Section 10A for the implementation sketch and Section 13 for acceptance tests.

### Module 4 — Checkpoints and timestamps
- Checkpoint (C2SP signed note): origin, tree size, base64 root, signed by the log key.
- Checkpoint root anchored with **FreeTSA RFC 3161**; `.tsr` stored.

### Module 5 — Independent witness (the core contribution)
Two **separate** statements:

| Statement | Meaning | Format |
|---|---|---|
| **Checkpoint cosignature** | "This checkpoint is consistent with the last one I cosigned" | C2SP `cosignature/v1` (timestamped Ed25519) |
| **Source-coverage record** | "Source X did / did not report as expected, and the log does / does not contain what it reported" | Custom signed, hash-chained witness record |

Witness behaviour:
1. **Receives heartbeats directly**, stamps them with its **own receive time**, rejects replays (hb_counter must increase).
2. **Independent timer:** if a source sends nothing for longer than the threshold (e.g. 3 missed heartbeats = 90 s), the witness writes a signed **`silent_source`** record; when it resumes, a signed **`source_resumed`** record with the missed counter range.
3. **Log-server stall:** if no new checkpoint arrives within N minutes while heartbeats show new events, writes a signed **`log_stalled`** record.
4. **Post-collection suppression check:** when cosigning, the witness checks **every** sequence a source has reported (from its last verified sequence up to the `last_event_seq` in heartbeats older than a grace period), not only the latest one. For each, it obtains the signed event bytes and inclusion proof, recomputes the leaf hash itself, and verifies the source signature and sequence number. Any missing or mismatched event → refuse to cosign + signed **`unlogged_events`** record naming the sequence. A failed lookup is recorded as "evidence unavailable" until its cause is established.
5. **Consistency check** before cosigning; inconsistent history → refuse + signed **`inconsistent_checkpoint`** record (rewrite / split view).

Gap record fields: witness name, monotonic record seq, previous record hash, source ID, last hb_counter, last event_seq and hash, gap start (witness receive time), detection time, reason, threshold, signature.

### Module 6 — Attacks and experiments

**Two baselines (N1, N2) and the proposed design (H):**
| Design | Description |
|---|---|
| **N1** | Plain log file + periodic whole-file SHA-256 |
| **N2** | Merkle log + signed checkpoints, **no** witness, no heartbeats |
| **H** | Full design: source signatures, two streams, Merkle log, witness with direct heartbeats, TSA |

**Attacks:**
| # | Attack | Expected (H) |
|---|---|---|
| T1 | Edit one stored entry | Detected (source signature / root) |
| T2 | Delete one entry | Detected (sequence gap + consistency) |
| T3 | Delete a range and renumber | Detected (renumbering breaks source signatures) |
| T4 | Reorder entries | Detected (prev hash chain / root) |
| T5 | Truncate the end of the log | Detected (witness-held checkpoint + heartbeat `last_event_seq`) |
| T6 | Rewrite whole log, re-sign with stolen log key | Detected (witness refuses inconsistent checkpoint; TSA-anchored old root) |
| T7 | Split view to two verifiers | Detected (cosignature comparison) |
| T8 | **Silence a source** (kill agent) | Detected (`silent_source` by witness timer) |
| T9 | **Log server silently drops one source's events** | Detected (`unlogged_events`: heartbeats report events the log lacks) |
| T10 | **Log server stops checkpointing** | Detected (`log_stalled`) |
| T11 | Replay old events / heartbeats | Rejected (high-water mark, counters) |
| T12 | Delete from source file **before** agent reads it | **Not detected** — outside boundary |
| T13 | Compromised source signs a false event | **Not detected** — integrity ≠ truth |

**Extended evaluation.** The solo minimum is in Section 12.

**Metrics:** detection rate per attack × design; **detection latency** for T8–T10; **false-positive rate** under normal bursty traffic, quiet periods and ±2 s network jitter (heartbeat threshold trade-off curve); proof size and verification time for 10³–10⁵ entries.
**Repetitions:** 30 per configuration first, up to 100 where feasible; report actual counts and 95 % confidence intervals.

### Module 7 — Retention and gap monitor
Configurable retention profile (default **CERT-In 180 days, India**), fast simulated clock. Reports **retention**, **integrity** and **coverage** as three separate properties.

### Module 8 — Evidence package
- **Primary:** SHA-256 hash of the actual exported electronic record (e.g. `incident_logs_2026-11-20.jsonl`) for the s.63 Part A fields, with the hash report enclosed.
- **Supplementary verification evidence:** Merkle inclusion proofs, signed checkpoint, witness cosignature, witness gap records, RFC 3161 token and its verification output.
- **Part B** left blank for a qualified expert; footer "Draft — preparation package, not a legal certificate".
- **Chain of custody:** every export logged.
- **Incident timeline** classes: **definite reporting gap** · **probable suppression** · **confirmed tampering** (independently verified) · **unknown cause**.
- **CERT-In draft** only for Annexure I-type incidents; human confirmation required.

---

### Module 9 — How much identity does an investigation need?

**Fixture.** Use three short, seeded cases with a known answer sheet: a quiet service with healthy heartbeats, a temporary network outage with recovery, and a collector that omits a signed event while the witness still receives heartbeats. Include at least two fictional accounts in each case, repeated activity by one account, a fictional email, and a synthetic client address. Keep the answer sheet separate from both exports. Vary the marked account so a reviewer cannot guess it from row order.

| Export | Intended reader | Fields released |
|---|---|---|
| Restricted | Evidence custodian handling an approved identity question | Original synthetic records, precise times, direct identifiers, witness references and verification material |
| Minimized | First-line analyst handling a named case | Case ID, service alias, event category, sequence, time rounded to the minute, witness status, and an account alias stable only within the case |

Generate fresh random aliases per case and keep each mapping in custodian-only storage. Build the minimized rows from an allowlist. Exclude free text, emails, client addresses and source proof attachments that contain original records. A separate OS account or an authenticated server must enforce access to the raw files, export operation and alias map. An analyst selecting a different command-line flag must still receive a denial. For approved disclosure, release only the requested identity and log case, requester, reason, approver and time.

**Verification after redaction.** Verify the original records against their checkpoint first. The custodian then signs a manifest containing the case ID, checkpoint reference, export policy version and digest of the exact minimized file. The analyst verifies that manifest and file. The original inclusion proof applies to the original bytes. A custodian with restricted access can reproduce the transformation using the saved case mapping. The analyst still trusts the custodian to apply the policy correctly.

**Paired experiment.** Freeze the same incident window, witness observations and question set for both views. For each case, score these five questions against the separate answer sheet. Permit “insufficient evidence” whenever that is the grounded answer.

| Question | Scoring rule |
|---|---|
| Which service is involved? | Correct service or assigned service alias |
| Is there a reporting gap, and in which minute does it begin? | Correct category and minute, or correctly reports no gap |
| Do direct witness observations establish a discrepancy with the collected log? | Correct yes/no/undetermined with an event or witness reference |
| Do the two marked events belong to the same account within this case? | Correct relationship using only fields available in the view |
| Which fictional email belongs to the marked event? | Score as identified only for the exact email. Record “requires escalation” separately. |

Report routine utility as correct answers to questions 1–4 out of 12 per view across three cases. Report identity answers separately out of 3. Count disclosed identifier **values and occurrences** by type (email, raw account ID, client address) across every analyst-visible file, including manifests. Include distinct case aliases separately to expose remaining linkability. Scan the package for planted identifiers and manually inspect the allowed columns. Log how many approvals and minutes it takes to answer one justified identity request. One student's timings are a lab observation.

**Submission table.** Fill this from actual runs. Explain every lost answer and any identifier that escapes the allowlist.

| View | Routine answers /12 | Identity answers /3 before approval | Raw identifier values / occurrences | Remaining linkability | Approval steps and time |
|---|---:|---:|---|---|---|
| Restricted | To measure | To measure | To measure | To inspect | To measure |
| Minimized | To measure | To measure | To measure | To inspect | To measure |

Choose the routine-triage view using a declared rule: prefer the view revealing fewer direct identifiers if it preserves the routine answers needed for the case. If it loses an essential answer, name the smallest additional field or escalation that would restore it. Time, service and activity patterns can still identify someone with outside knowledge.

### Module 10 — Policy, risk and incident recovery

| Policy level | Campus policy and evidence |
|---|---|
| Enterprise (ESSP) | The IT head assigns responsibility for monitoring and limits disclosure of student activity to authorized investigations. Include the named roles on the case sheet. |
| Issue-specific (ISSP) | The incident lead opens a case before an analyst receives an export. A custodian records the reason and approval before releasing an identity. Show one approved request and one refusal. |
| System-specific (SysSP) | Analyst credentials permit the minimized export for their assigned case. Test direct access to the raw file, alias map, and another case. Each should be denied. |

**Recovery drill.** Record the last healthy heartbeat, first gap alert, triage time, service restoration and first verified checkpoint after recovery. During the outage, label monitoring coverage as incomplete and preserve the witness record. On recovery compare the source's signed sequence with the collector, identify the missing interval, and document which events can be accounted for. Close the case with an owner and the remaining uncertainty. Repeat with a quiet but healthy source to check false alarms.

| Risk | Control and owner | Residual risk to record |
|---|---|---|
| Collector history changes | Independent checkpoint verification, evidence custodian | Events lost before source observation remain unknowable |
| Routine export exposes identities | Allowlisted export and access tests, incident lead | Rare event times or patterns may identify someone |
| Source stops reporting | Witness timeout and recovery drill, service owner | The missing interval may have several possible causes |

Rate likelihood and impact as low, medium or high before and after controls. Give one sentence of rationale per rating and cite a test or an explicit assumption.

| Course comparison | Design decision | Evidence and boundary |
|---|---|---|
| GDPR Article 5(1)(c), data minimisation | Limit routine export to fields needed for triage | Compare routine answers and identifier exposure. Collection and retention of the restricted original require separate justification. |
| DPDP Act 2023, section 8(5), reasonable security safeguards | Restrict access to identifiable exports and the mapping | Record denied access and approved disclosure. This is an educational mapping to the statutory text. Section 8 commences on 13 May 2027 (G.S.R. 843(E)), so this is a forward-looking mapping, not a current-duty claim. |
| CERT-In Directions and BSA section 63 | Distinguish protected originals, analyst copies and evidence preparation | Show an export digest and a custody record. A retention simulation or a draft form is evidence of prototype behaviour only. |

---

## 10. Threat model

| Attacker | Example | Status |
|---|---|---|
| Modifies logs after collection | Edit/delete/reorder/truncate on log server | Detected |
| Compromises log server and key | Rewrite + re-sign; drop a source; stop checkpointing; split view | Detected via witness (direct heartbeats, consistency, coverage records) |
| Disables collection at the source | Kills agent / blocks network | Detected as reporting gap (cause unknown) |
| Deletes before the agent observes | Edits source file before tailing | **Out of boundary** |
| Compromises a source key | Signs false events | **Not detected** |
| Compromises the witness | Cosigns anything / suppresses gap records | Partly — TSA anchors and a second verifier; stated limitation |

---

## 10A. Technical implementation

The following sketches cover the original logging design, including extensions. Section 12 defines the solo submission scope. Persist source counters, hashes and witness state across restarts. For coverage claims, bind the signed event bytes to the verified leaf and check the required sequences in the incident interval. Verifying only the most recent leaf leaves earlier omissions unresolved. A failed lookup records unavailable evidence until the cause can be established.

### Deployment
| Component | Machine | Port |
|---|---|---|
| Source agents | A | — |
| `log_server` | A | 9000 |
| `witness` | **B (separate laptop/VM, own key and storage)** | 9100 |
| `verifier` | B or C | — |

### API
| Method | Endpoint | Service | Purpose |
|---|---|---|---|
| POST | `/ingest` | log_server | Signed event or heartbeat copy |
| GET | `/checkpoint` | log_server | Latest signed checkpoint note |
| GET | `/proof/inclusion?index=&size=` | log_server | Inclusion path |
| GET | `/proof/consistency?first=&second=` | log_server | Consistency path |
| GET | `/lookup?src=&seq=` | log_server | Leaf index of a source event |
| POST | `/heartbeat` | **witness** | Signed heartbeat directly from a source |
| POST | `/add-checkpoint` | witness | Note + consistency proof → cosignature or signed refusal |
| GET | `/records?from=` | witness | Signed gap / refusal records |

### Database (SQLite)
```sql
-- log_server.db (Machine A)
CREATE TABLE entries (idx INTEGER PRIMARY KEY, src TEXT, event_seq INTEGER,
                      t_event TEXT, t_collect TEXT, body BLOB, leaf_hash BLOB);
CREATE TABLE src_state (src TEXT PRIMARY KEY, hwm INTEGER, last_hash TEXT);
CREATE TABLE gaps (src TEXT, from_seq INTEGER, to_seq INTEGER, detected_at TEXT, kind TEXT);
CREATE TABLE checkpoints (size INTEGER PRIMARY KEY, root BLOB, note TEXT,
                          tsq BLOB, tsr BLOB, clock_offset_ms REAL);

-- witness.db (Machine B only)
CREATE TABLE cp_state (origin TEXT PRIMARY KEY, size INTEGER, root BLOB, note TEXT, rx_time REAL);
CREATE TABLE hb_state (src TEXT PRIMARY KEY, hb_counter INTEGER, last_event_seq INTEGER,
                       last_event_hash TEXT, rx_time REAL, open_gap INTEGER);
CREATE TABLE records (rec_seq INTEGER PRIMARY KEY, prev_hash TEXT, body TEXT, sig TEXT);
```

### Source agent (two streams)
```python
# sources/agent.py
import hashlib, json, time, base64
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()
def b64(b): return base64.b64encode(b).decode()

class SourceAgent:
    def __init__(self, src_id, sk):
        self.src, self.sk = src_id, sk
        self.event_seq, self.prev = 0, "0" * 64
        self.hb_counter = 0

    def event(self, msg: str) -> dict:
        self.event_seq += 1
        body = {"src": self.src, "event_seq": self.event_seq, "prev": self.prev,
                "t": time.time(), "msg": msg}
        b = canon(body); h = hashlib.sha256(b).hexdigest()
        self.prev = h
        return {**body, "h": h, "sig": b64(self.sk.sign(b))}

    def heartbeat(self) -> dict:
        self.hb_counter += 1
        body = {"src": self.src, "hb_counter": self.hb_counter,
                "last_event_seq": self.event_seq, "last_event_hash": self.prev,
                "sent": time.time()}
        return {**body, "sig": b64(self.sk.sign(canon(body)))}
```
Events → `log_server/ingest`; heartbeats → `witness/heartbeat` **and** `log_server/ingest`.

### Collector continuity (high-water mark + reorder buffer)
```python
# collector/continuity.py
REORDER_WINDOW = 50

def on_event(st, ev, accept, record):
    """st: per-source dict {hwm, last_hash, buf}; accept(ev) appends to Merkle log;
       record(kind, info) appends a signed GAP/REJECT record."""
    seq = ev["event_seq"]
    if seq <= st["hwm"]:
        if st["seen"].get(seq) == ev["h"]:
            return "duplicate"
        record("replay_or_rollback", {"src": ev["src"], "seq": seq})
        return "rejected"
    st["buf"][seq] = ev
    while st["hwm"] + 1 in st["buf"]:                     # drain in order
        nxt = st["buf"].pop(st["hwm"] + 1)
        if nxt["prev"] != st["last_hash"]:
            record("chain_break", {"src": nxt["src"], "seq": nxt["event_seq"]})
        accept(nxt)
        st["hwm"], st["last_hash"] = nxt["event_seq"], nxt["h"]
        st["seen"][nxt["event_seq"]] = nxt["h"]
    if st["buf"] and max(st["buf"]) - st["hwm"] > REORDER_WINDOW:   # give up waiting
        first = min(st["buf"])
        record("seq_gap", {"src": ev["src"], "from": st["hwm"] + 1, "to": first - 1})
        st["hwm"] = first - 1
        st["last_hash"] = st["buf"][first]["prev"]        # resume chain at next buffered event
        return on_event(st, st["buf"].pop(first), accept, record)
    return "ok"
```

### RFC 9162 Merkle tree (verify locally against reference roots and randomized proofs)
```python
# merkle/tree.py
import hashlib
def H(b: bytes) -> bytes: return hashlib.sha256(b).digest()
def leaf_hash(entry: bytes) -> bytes: return H(b"\x00" + entry)
def node_hash(l: bytes, r: bytes) -> bytes: return H(b"\x01" + l + r)

def split(n: int) -> int:            # largest power of 2 strictly less than n (n > 1)
    k = 1
    while k * 2 < n:
        k *= 2
    return k

class MerkleLog:
    def __init__(self):
        self.leaves: list[bytes] = []
        self._cache: dict[tuple[int, int], bytes] = {}

    def append(self, entry: bytes) -> int:
        self.leaves.append(leaf_hash(entry))
        return len(self.leaves) - 1

    def mth(self, lo: int, hi: int) -> bytes:
        n = hi - lo
        if n == 0: return H(b"")
        if n == 1: return self.leaves[lo]
        key = (lo, hi)
        if key in self._cache: return self._cache[key]
        k = split(n)
        h = node_hash(self.mth(lo, lo + k), self.mth(lo + k, hi))
        if n & (n - 1) == 0:
            self._cache[key] = h
        return h

    def root(self, size: int | None = None) -> bytes:
        return self.mth(0, len(self.leaves) if size is None else size)

    def inclusion_proof(self, m: int, n: int) -> list[bytes]:
        def path(m, lo, hi):
            if hi - lo == 1: return []
            k = split(hi - lo)
            if m < k: return path(m, lo, lo + k) + [self.mth(lo + k, hi)]
            return path(m - k, lo + k, hi) + [self.mth(lo, lo + k)]
        return path(m, 0, n)

    def consistency_proof(self, m: int, n: int) -> list[bytes]:
        def sub(m, lo, hi, complete):
            size = hi - lo
            if m == size: return [] if complete else [self.mth(lo, hi)]
            k = split(size)
            if m <= k: return sub(m, lo, lo + k, complete) + [self.mth(lo + k, hi)]
            return sub(m - k, lo + k, hi, False) + [self.mth(lo, lo + k)]
        return sub(m, 0, n, True)
```

```python
# merkle/verify.py  (RFC 9162 §2.1.3.2 and §2.1.4.2)
def verify_inclusion(leaf_h, index, size, path, root) -> bool:
    if index >= size: return False
    fn, sn, r = index, size - 1, leaf_h
    for p in path:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not (fn & 1) and fn != 0:
                    fn >>= 1; sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1; sn >>= 1
    return sn == 0 and r == root

def verify_consistency(first, second, first_root, second_root, proof) -> bool:
    if first == second: return not proof and first_root == second_root
    if first == 0 or first > second: return first == 0
    if not proof: return False
    path = list(proof)
    if first & (first - 1) == 0:
        path = [first_root] + path
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1; sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr); sr = node_hash(c, sr)
            if not fn & 1:
                while not (fn & 1) and fn != 0:
                    fn >>= 1; sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1; sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root
```

### Log checkpoint signature (C2SP signed-note, Ed25519, type 0x01)
```python
# checkpoint/note.py
import base64, hashlib
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

def raw_pub(sk): return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

def checkpoint_text(origin: str, size: int, root: bytes) -> str:
    return f"{origin}\n{size}\n{base64.b64encode(root).decode()}\n"

def note_key_id(name: str, pub: bytes) -> bytes:        # SHA-256(name || 0x0A || 0x01 || pub)[:4]
    return hashlib.sha256(name.encode() + b"\n" + b"\x01" + pub).digest()[:4]

def sign_checkpoint(text: str, name: str, sk) -> str:   # signs note text incl. final newline
    sig = sk.sign(text.encode())
    return text + "\n" + f"— {name} {base64.b64encode(note_key_id(name, raw_pub(sk)) + sig).decode()}\n"
```

### Witness cosignature (C2SP `cosignature/v1`, separate from the log signature)
```python
# witness/cosign.py
import time
def cosig_key_id(name: str, pub: bytes) -> bytes:        # SHA-256(name || 0x0A || 0x04 || pub)[:4]
    return hashlib.sha256(name.encode() + b"\n" + b"\x04" + pub).digest()[:4]

def cosign(text: str, name: str, sk, ts: int | None = None) -> str:
    ts = int(time.time()) if ts is None else ts
    msg = f"cosignature/v1\ntime {ts}\n" + text          # text = origin\nsize\nroot\n (no extensions)
    sig = sk.sign(msg.encode())
    blob = cosig_key_id(name, raw_pub(sk)) + ts.to_bytes(8, "big") + sig   # key ID + 72-byte timestamped sig
    return f"— {name} {base64.b64encode(blob).decode()}\n"
```
Test against the C2SP spec's worked example (or a Go reference such as `sumdb/note` / Sigsum) before relying on it.

### Witness: direct heartbeats, timer, signed records
```python
# witness/app.py
from fastapi import FastAPI, HTTPException
import asyncio, time, hashlib, json
from merkle.tree import leaf_hash
from merkle.verify import verify_inclusion, verify_consistency
app = FastAPI()
HB_INTERVAL, MISSED = 30, 3          # threshold = 90 s
CP_STALL_S = 300

@app.post("/heartbeat")
def heartbeat(hb: dict):
    verify_source_sig(hb)                                   # source public key registry
    st = db.hb_state(hb["src"])
    if st and hb["hb_counter"] <= st.hb_counter:
        raise HTTPException(409, "replayed_heartbeat")
    if st and st.open_gap:
        write_record("source_resumed", src=hb["src"],
                     missed_from=st.hb_counter + 1, missed_to=hb["hb_counter"] - 1)
    db.save_hb(hb["src"], hb["hb_counter"], hb["last_event_seq"],
               hb["last_event_hash"], rx_time=time.time(), open_gap=False)   # witness clock
    return {"ok": True}

async def monitor():                                        # independent timer
    while True:
        now = time.time()
        for st in db.all_hb_states():
            if not st.open_gap and now - st.rx_time > HB_INTERVAL * MISSED:
                write_record("silent_source", src=st.src, last_hb=st.hb_counter,
                             last_event_seq=st.last_event_seq, last_event_hash=st.last_event_hash,
                             gap_start=st.rx_time, threshold_s=HB_INTERVAL * MISSED)
                db.mark_gap(st.src)
        cp = db.cp_state()
        if cp and now - cp.rx_time > CP_STALL_S and db.any_new_events_since(cp.rx_time):
            write_record("log_stalled", last_cp_size=cp.size, since=cp.rx_time)
        await asyncio.sleep(5)

@app.on_event("startup")
async def start(): asyncio.create_task(monitor())

@app.post("/add-checkpoint")
def add_checkpoint(req: dict):
    cp = parse_and_verify_checkpoint(req["note"], LOG_PUBKEY)
    st = db.cp_state()
    if st and (cp.size < st.size or not verify_consistency(
            st.size, cp.size, st.root, cp.root, req["consistency_proof"])):
        write_record("inconsistent_checkpoint", size=cp.size, prev_size=st.size if st else 0)
        raise HTTPException(409, "inconsistent")
    for hb in db.heartbeats_older_than(time.time() - GRACE_S):      # coverage check
        start = db.verified_upto(hb.src) + 1                         # persisted per source
        for seq in range(start, hb.last_event_seq + 1):              # every reported sequence
            p = fetch_inclusion(hb.src, seq, cp.size)                # {event_bytes, index, path} or None
            if p is None:
                write_record("evidence_unavailable", src=hb.src, seq=seq, cp_size=cp.size)
                raise HTTPException(422, "evidence_unavailable")
            ev = json.loads(p.event_bytes)
            ok = (verify_inclusion(leaf_hash(p.event_bytes), p.index, cp.size, p.path, cp.root)
                  and verify_source_sig(ev) and ev["src"] == hb.src and ev["event_seq"] == seq
                  and (seq != hb.last_event_seq or ev["h"] == hb.last_event_hash))
            if not ok:
                write_record("unlogged_events", src=hb.src, missing_seq=seq, cp_size=cp.size)
                raise HTTPException(422, "unlogged_events")
        db.set_verified_upto(hb.src, max(start - 1, hb.last_event_seq))
    db.save_cp(cp.origin, cp.size, cp.root, req["note"], rx_time=time.time())
    return {"cosignature": cosign(cp.text, WITNESS_NAME, WITNESS_SK)}

def write_record(reason: str, **fields):
    prev = db.last_record()
    body = {"witness": WITNESS_NAME, "rec_seq": (prev.rec_seq + 1) if prev else 1,
            "prev_hash": prev.hash if prev else "0" * 64,
            "reason": reason, "detected_at": time.time(), **fields}
    sig = WITNESS_SK.sign(canon(body))
    db.insert_record(body, hashlib.sha256(canon(body)).hexdigest(), b64(sig))
```

### Trusted timestamp (RFC 3161, FreeTSA)
```bash
openssl ts -query -data root.bin -no_nonce -sha512 -cert -out cp.tsq
curl -s -H "Content-Type: application/timestamp-query" --data-binary @cp.tsq https://freetsa.org/tsr -o cp.tsr
curl -sO https://freetsa.org/files/cacert.pem && curl -sO https://freetsa.org/files/tsa.crt
openssl ts -verify -in cp.tsr -queryfile cp.tsq -CAfile cacert.pem -untrusted tsa.crt   # Verification: OK
```

### Evidence package
- `evidence/export.py`: export the record range → `export.jsonl`; **SHA-256 of that file** = Part A hash.
- `evidence/s63_draft.py` (Jinja2 → HTML): Part A fields (record description, source/host details, SHA-256, algorithm, date/time IST), hash report enclosure listing the supplementary proofs; Part B blank; draft footer.
- `evidence/timeline.py`: merges events and witness records; classes = definite reporting gap / probable suppression / confirmed tampering / unknown cause.
- `evidence/certin_draft.py`: Annexure I-type only, `human_confirmed=False` until confirmed.

### Requirements
```text
fastapi
uvicorn[standard]
httpx
cryptography
numpy
matplotlib
jinja2
pytest
pymerkle        # test oracle (roots only)
# system: openssl, curl
```

---

## 11. Technology stack
| Need | Tool (free, local) |
|---|---|
| Language | Python 3.11+ |
| Hashing / signatures | hashlib SHA-256, `cryptography` Ed25519 |
| Timestamps | OpenSSL `ts` + FreeTSA |
| Services | FastAPI (log server, witness) |
| Storage | SQLite |
| Tests | pytest (+ pymerkle oracle) |
| Charts | Matplotlib |
| Hardware / cost | Two machines (or laptop + VM) · ₹0 |

---

## 12. Solo build plan

| Day | Priority | Evidence to keep |
|---|---|---|
| 1 | Freeze fixture, question sheet, policy and role permissions. Run known-answer Merkle tests. | Reproducible seed and expected answers |
| 2 | Produce signed events, direct heartbeats and independently stored checkpoints. | Verified healthy run on two machines or VMs |
| 3 | Compare signed log alone (N2) and witnessed design (H) on an edited record, a silent source, omitted events and a healthy quiet period. | Actual detection outcomes, elapsed times and any false alerts |
| 4 | Implement two export views, case aliases, manifest verification and access denials. | Reproducible exports and permission-test results |
| 5 | Score both views, run one approved identity request and the recovery drill. | Completed comparison, incident timeline and residual-risk register |
| 6 | Repeat selected runs with different seeds and realistic timing. Investigate failed tests. | Counts with denominators and explanations |
| 7 | Assemble policy mapping, charts, sources and demo capture. | Reproducible evidence bundle with synthetic records |
| 8 | Write the report, rehearse the viva and verify exports on the second machine. | Timed demo and signed manifests |

**Five-day fallback.** Complete days 1–5 with the three short fixture cases. Use a shortened, disclosed heartbeat threshold for the live demo. If a consistency-proof implementation delays the build, reverify the full retained prefix against the previous witnessed root for the small dataset. Disclose the extra verification cost. Optional extensions, in order, are repeated performance measurements, trusted timestamps, the formal evidence drafts, and additional ingestion adapters.

## 13. Acceptance tests

- Record actual outcomes for both log designs. Save the witness observation that supports each classification. Track missed detections and false alarms.
- A healthy quiet service continues to send heartbeats. A recovering source produces a gap record and a subsequent recovery record.
- Analyst access to original files, mapping and another case is denied. Search the entire minimized bundle for planted identifiers. Record and correct any disclosure.
- Verify the original on the custodian account and the signed minimized manifest on the analyst account. A changed minimized row fails the digest check.
- Repeated appearances of one account share an alias within the case and receive independent aliases across cases. Inspect remaining indirect identifiers.
- Submit the paired answer sheet, comparison table, approved-request record, recovery timeline and policy recommendation. Report small-sample counts directly.

## 14. Eight-minute demo

1. **0–2 min.** Show the campus case and a healthy checkpoint. Introduce a simulated reporting gap. Show what the witness can establish about the missing interval.
2. **2–4 min.** Open the analyst view, reconstruct the timeline and link two events to the same case alias. Show a denied attempt to open the mapping.
3. **4–6 min.** Give the case-specific reason for an identity request, switch credentials, approve it and inspect the disclosure record. Verify the minimized export on the second machine.
4. **6–8 min.** Show the recovery record and measured comparison. Identify one question that required more detail, one residual privacy risk, and the routine export policy the results support.

## 15. Limitations
- Synthetic cases measure disclosure and investigation utility for the selected tasks. Pseudonyms, service names and timing can still permit inference. The raw store remains sensitive.
- Deletion before the agent observes, and false events from a compromised source, are undetectable.
- A reporting gap does not identify its cause.
- If the witness is controlled by the same administrator as the log server, independence is lost.
- Lab scale; absolute timings will differ in production.
- Admissibility depends on an expert's Part B and the court.

## 16. Future enhancements
Multiple witnesses with quorum; forward-secure source keys; kernel-level collection (eBPF) to narrow the collection boundary; SIEM integration; additional verified retention profiles.

## 17. Likely viva questions
| Question | Answer |
|---|---|
| Why preserve two views? | The original supports verification and justified identity questions. The analyst view supports routine triage with a measured disclosure cost. |
| What does the analyst’s manifest establish? | The custodian signed this version of the export. Reproducing the redaction requires access to the original and case mapping. |
| How would you choose a default? | Use the paired results to identify which view answers routine questions with less disclosure, then state when the lead should approve an exception. |
| Trillian/Rekor already exist — what's new? | They prove a log wasn't rewritten. This project adds an independent witness that receives source heartbeats directly and signs source-coverage records, so silence and post-collection suppression become third-party evidence — evaluated against two baselines. |
| Why not just a SIEM "source silent" alert? | The alert lives inside the system an attacker may control; here the witness is separate and its records are signed and hash-chained. |
| What if the attacker deletes before your agent reads? | Outside the stated boundary; the main experiments use a generator that signs at creation. |
| Does a missing heartbeat prove an attack? | No — it is a definite reporting gap; cause is classified separately. |
| Is the output admissible? | It prepares Part A, the SHA-256 hash report and supplementary proofs; Part B needs an expert, and the court decides. |

## 18. References

- [NPTEL course overview, Cyber Security and Privacy](https://onlinecourses.nptel.ac.in/e-learning/preview/noc25_cs116)
- [GDPR, Articles 5 and 32, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng)
- [Digital Personal Data Protection Act 2023, India Code](https://www.indiacode.nic.in/bitstream/123456789/22037/1/a2023-22.pdf)
- [DPDP commencement notification, India Code](https://upload.indiacode.nic.in/showfile?actid=AC_CEN_45_0_00003_2023-22_1763464807080&filename=c56ceae6c383460ca69577428d36828b.pdf&type=hindinotification)
- [CERT-In Directions of 28 April 2022](https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf)
- [Bharatiya Sakshya Adhiniyam 2023, section 63 and Schedule](https://www.indiacode.nic.in/indiacode/bitstream/123456789/20063/1/aa202347.pdf)

- RFC 9162 — https://datatracker.ietf.org/doc/html/rfc9162
- C2SP signed-note — https://github.com/C2SP/C2SP/blob/main/signed-note.md
- C2SP tlog-cosignature — https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md
- KIT thesis (truncation detection) — https://publikationen.bibliothek.kit.edu/1000117650/62825739
- Deletion-detectable logs (renumbering attack) — https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/7822989
- Nitro (CCS 2025) — https://arxiv.org/abs/2509.03821
- FreeTSA — https://freetsa.org/

**Verify before final submission:** FreeTSA reachable from your network; exact Part A field list from the official BSA text.
