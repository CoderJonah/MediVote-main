# Legacy code audit record

This is the record of an audit of the code under `legacy/`: the previous
MediVote code base, moved there unchanged when MediVote 2 was started.  It
explains why none of that code is reused.

**Result.**  The legacy application cannot start as committed.  Every security
feature it advertises (anonymous voting, zero-knowledge proofs, blind
signatures, homomorphic tallying, threshold decryption, a blockchain) is a
placeholder, is not connected to the voting path, or is broken.  Credentials
and voter data were committed to the repository.  Nothing under `legacy/` may
be deployed, and the repository owner has something to do about the history:
see section 2.

## 1. Scope and method

* **What was audited.**  The 86 files under `legacy/` (48 of them Python).
  All 86 are byte-identical to the files at commit `b65b66f` on `main`
  (84 are recorded by git as 100 % renames; the other two were compared by
  blob id).
* **How.**  By reading the files.  Syntax claims were checked with
  `python3 -m py_compile` on every Python file, and again with the built-in
  `compile()`, which leaves no cache files behind.  Import claims were
  checked by parsing the files with `ast` and listing the names each module
  defines.  A few claims about behaviour were checked by re-implementing the
  few lines in question in a scratch script outside the repository; those are
  marked *(replica)*.
* **What was not done.**  No legacy code was imported or run, no legacy
  dependency was installed, and nothing was sent over the network.  Section 6
  lists what could not be verified for that reason.
* **Citations** are `path:line`.  A claim without a citation is a summary of
  the cited claims around it.
* **Secrets.**  This document never quotes a secret, password, key or personal
  data.  It names the file and line where one is.  Do not add such values
  here.

Severity scale used below:

| Severity | Meaning |
|---|---|
| Blocker | The code cannot run as committed. |
| Critical | Defeats ballot secrecy, tally integrity or eligibility, or hands out administrative control. |
| High | A security mechanism that does not do what it says, or a weakness that needs one more condition to exploit. |
| Medium | A process, configuration or reliability defect. |

## 2. Action for the repository owner: credentials and voter data in history

Credential and voter-data files were committed to this repository and are in
its history on the `main` branch.  They were removed from this branch by
commit `8963a87`, but removing a file in a new commit does not remove it from
history, and they are still present at the tip of `main` (`b65b66f`).

Paths (contents deliberately not opened for this audit, and not reproduced):

```
ADMIN_CREDENTIALS_SECURITY_SERVICE.txt
backend/ADMIN_CREDENTIALS_SECURITY_SERVICE.txt
backend/cache/ballots.json
backend/cache/sync_status.json
backend/cache/voters.json
backend/cache/votes.json
blockchain_data/blockchain.json
cache/ballots.json
cache/sync_status.json
cache/voters.json
cache/votes.json
network_data/nodes.json
voter_data/active_sessions.json
voter_data/voter_audit.json
voter_data/voter_credentials.json
```

What the code says about them: `legacy/backend/security_service.py:274-304`
writes a generated administrator password in clear text to a file with the
first name above (file name at line 278, write at 294-302) and also logs it
(287-289).  `legacy/backend/voter_registry.py:68-75` names the three
`voter_data/` files as its stores for voter credentials, sessions and the
voter audit log.

In addition, hard-coded secrets and default passwords are in source files that
are still in this branch and in history (section 3.9).

**Anything in those files and at those lines must be treated as public.**
What to do:

1. **Rotate.**  Change every credential that appears there, and anything
   derived from or protected by it: administrator passwords, API keys, JWT
   signing secrets, encryption keys.  Never reuse any of them.
2. **Treat the voter data as disclosed.**  If any of it describes real people,
   find out what obligations follow (for example breach notification).
3. **Consider rewriting history** to remove the files (for example with
   `git filter-repo`), then force-push every branch and tag, and ask the
   hosting provider to purge cached copies.  This is clean-up, not a fix:
   clones and forks made before the rewrite keep the data, which is why step 1
   comes first.
4. **Keep it from happening again.**  The `.gitignore` on this branch already
   excludes these runtime paths; keep it that way when branches are merged.

## 3. Findings

### 3.1 The application cannot start (Blocker)

* **Syntax error.**  `python3 -m py_compile` succeeds for 47 of the 48
  Python files and fails for one: `legacy/backend/api/auth.py`, line 695,
  `SyntaxError: 'await' outside async function`.  `get_current_session` is
  declared with a plain `def` at `legacy/backend/api/auth.py:673` and uses
  `await` at 695-696.
* **The entry point imports that file.**  `legacy/backend/main.py:288` imports
  `api.auth` (with `AUTH_API_AVAILABLE = True` set at line 87), and
  `legacy/backend/api/voting.py:24` imports `get_current_session` from it, so
  the import of `api.voting` at `legacy/backend/main.py:296` fails as well.
  `legacy/backend/main_fixed.py:23` imports the same module inside a `try`
  whose handler (line 28) catches only `ImportError`; a `SyntaxError` is not
  one.
* **Imports of names that do not exist.**  `legacy/backend/main.py:68` runs
  `from cache_manager import cache_manager`.  The file
  `legacy/backend/cache_manager.py` exists but defines no such name: by its
  own docstring it is a node module, and at line 40 it tries to import
  `VoteCacheManager` from itself (inside the `try` at 37-45).  No class
  `VoteCacheManager` is defined anywhere under `legacy/`.  The same missing
  name is imported at `legacy/backend/security_service.py:783` and
  `legacy/backend/core/key_integration.py:734`.  `legacy/backend/main.py`
  uses it in eight places (for example at 343 and 349-351).
  `legacy/backend/main_fixed.py:35` imports `VoteTallyingSystem`; only
  `RealVoteTallyingSystem` exists
  (`legacy/backend/core/crypto/homomorphic_encryption.py:548`).
* **Undefined names in annotations.**  `MediVoteSecurityManager` is used as a
  parameter annotation at `legacy/backend/security_service.py:626` and
  `legacy/backend/cache_manager.py:1181`.  It is defined only in
  `legacy/backend/core/key_integration.py:38` and neither file imports it or
  defers annotation evaluation, so on Python 3.13 and earlier both modules
  raise `NameError` while the class body is executed *(replica, Python
  3.13)*.  `legacy/backend/main.py:71` imports `security_service`.
* **Callers and callees do not match.**  In this table "main" stands for
  `legacy/backend/main.py` and "zk" for `legacy/backend/zk_voting_system.py`.

  | The caller | What is defined |
  |---|---|
  | `get_zk_voting_system(encryption_service)` at main:440, main:568, main:622 and main:1383 | The function takes no argument (zk:538) |
  | `cast_anonymous_vote(choice=, voter_did=, ballot_id=)` at main:1398-1402 | The signature is `(choice, voter_private_key, ballot_id, candidates)` (zk:200-206) |
  | `verify_anonymous_vote(...)` at main:443 | Only `verify_anonymous_vote_with_receipt` exists (zk:329) |
  | `get_voting_statistics()` at main:623 | Only `get_anonymous_vote_statistics(ballot_id)` exists (zk:520) |
  | Reads `commitment_id`, `vote_hash`, `anonymity_level` (main:1410-1417) and `zk_proof_verified` (main:1456) from the result | The result has none of these keys (zk:275-282) |

  Also, `legacy/backend/api/auth.py:339` and `:510` construct
  `RealZKVerifier("./circuits")` and call `.verify_eligibility(...)` (357,
  528); the class takes a verification key and has only `verify_proof`
  (`legacy/backend/core/crypto/zero_knowledge.py:377-380`).
* **Mixed import styles.**  `legacy/backend/api/auth.py:295` uses a relative
  import that climbs above its top-level package, next to absolute imports of
  the same package.  `legacy/blockchain_node.py:27-31` puts `backend/core` on
  `sys.path` and imports `blockchain` as a top-level module, but
  `legacy/backend/core/blockchain.py:18` uses a relative import that needs a
  parent package; the `except ImportError` at `legacy/blockchain_node.py:34`
  turns that into a "mock mode" (by reading; not run).
* **The second voting path always rejects.**  `legacy/backend/api/voting.py:253-257`
  checks the ballot token against the JSON text of the token itself, while
  the verifier compares against the hash stored in the token
  (`legacy/backend/core/crypto/blind_signatures.py:237-245`), which is the
  hash of the ballot.  The two never match (by reading).

### 3.2 Ballot secrecy: the server sees and records who voted for what (Critical)

* **The choice arrives in clear text from an identified voter.**  The
  cast-vote handler requires an authenticated voter session
  (`legacy/backend/main.py:1378`) and reads the plain `choice` from the request
  body (1399).  The browser sends `{ballot_id, choice, session_id}` unencrypted
  (`legacy/frontend/js/vote.js:262-266`) and writes the voter's user name,
  identifier and choice to the console (268-273).  No client-side cryptography
  exists in `legacy/frontend` or `legacy/static` (searched for the Web Crypto
  API and common libraries).  The second API does the same:
  `legacy/backend/api/voting.py:141-145` passes the plain choices with the
  session id to the server-side "blind signature" flow, and line 156 logs the
  voter identifier.
* **The audit log joins voter to vote.**  `legacy/backend/main.py:1390-1393`
  and `:1427-1430` write audit events containing the voter id, user name, IP
  address, ballot id and the id of the stored vote, through
  `legacy/backend/voter_registry.py:180-197`, to the voter audit file named at
  line 75.  The record stored under that vote id carries the timestamp and
  receipt id (`legacy/backend/main.py:1405-1418`).
* **The "nullifier" identifies the voter.**  It is an unkeyed SHA-256 of the
  caller-supplied voter string, the ballot id and a fixed label
  (`legacy/backend/zk_voting_system.py:131`, `:210`), stored with the ballot
  (242-253).  The caller passes the voter's identifier for that string
  (`legacy/backend/main.py:1400`; the call as written fails, see 3.1), so
  anyone who knows a voter's identifier could recompute the value that
  indexes that voter's ballot.
* **An endpoint written to return the voter identifier.**
  `legacy/backend/main.py:487-513` needs no authentication and returns the
  stored `voter_did` field (509) together with ballot id, timestamp and vote
  hash for a receipt id.  The handler at 1405-1418 does not set that field;
  the record format that does is `encrypt_vote_record`
  (`legacy/backend/security_service.py:562-604`), which keeps the voter
  identifier (588) and user name (589) next to the receipt id (593) and a
  deterministic per-candidate tag (573-575).  That function has no caller in
  this snapshot.
* **Database schema.**  The SQLite audit table has a record id, a user id and a
  timestamp (`legacy/backend/core/secure_database.py:208-216`), and
  `store_vote` writes the vote id with the id of the user who cast it
  (628-629).  `store_vote` has no caller in this snapshot, so the `votes`
  table is never written.  In `legacy/database/init.sql` the table called
  `encrypted_votes` stores the candidate in clear in every row with a
  timestamp (40-49), and `audit_log` stores a voter identifier with a
  timestamp (52-59), so rows can be matched by time.  That file also mixes
  MySQL statements (4-5) with PostgreSQL types (9, 57); it was not run against
  a database.
* **Blind-signature bookkeeping.**
  `legacy/backend/core/crypto/blind_signatures.py:298-302` stores, per voter
  session, the hash of the *unblinded* ballot, and the token later presented
  carries the same hash (224).
* **Registration.**  `legacy/backend/main.py:1210-1277` needs no
  authentication, stores identity fields (1237-1252) in a plain dictionary
  and marks the new voter as verified (1244).  The same function generates the
  voter identifier used above (1222).

### 3.3 Tally and verification results are made up (Critical)

* **Random tally.**  `legacy/backend/api/voting.py:530-546` imports `random`
  (531), seeds it with `hash(election_id)` (532), gives each candidate
  `random.randint(...)` votes (544) and gives the last candidate what is left
  (541).  The result is labelled `homomorphic_tallying` and comes with a
  "verification proof" that is a SHA-256 over those numbers (552-560).  The
  loops before it do nothing (474-491, with `pass` at 487; 510-528).  A comment
  at 493-494 says no randomization is used.  Any voter session can call the
  endpoint (417; the docstring at 423 says it would normally be restricted).
  *(replica)*: with 100 stored votes and three candidates, 50 different seeds
  gave 50 different results; with one stored vote, 43 of 200 seeds gave a
  negative count.  String hashes differ between Python processes by default,
  so the result also changes when the server restarts.
* **Results endpoint credits the first candidate.**  In
  `legacy/backend/main.py:566-602`, when the "zero-knowledge" count is all
  zeros, the fallback loop (586-597) adds every vote to the first candidate
  whose count is below the number of votes, which is the first candidate
  listed, whatever the voter chose.  In the other branch (598-599) the
  variable used at 602 was never assigned, which ends in HTTP 500 (649-651).
* **The "zero-knowledge" count is always zero.**  Ballot ids follow the
  pattern built at `legacy/backend/main.py:1298`.
  `legacy/backend/zk_voting_system.py:440` skips a vote unless the ballot id
  is a substring of a SHA-256 hex digest (the value assigned at 228-230 and
  stored at 248), which such an id never is, so no vote is counted.  Line 522
  has the same test.  Line 494 tests for the prefix of a raw Fernet token, but
  the stored value was base64-encoded again at 325, so every choice decodes as
  the placeholder at 508 *(replica for the prefix)*.  The per-candidate lists
  built at 394-415 are never passed on, and the tally at 419 runs on a system
  created a few lines earlier with new keys and no votes (388-389).
* **Verification endpoints.**  In `legacy/backend/api/verification.py` a vote
  is "verified" when the ballot list is not empty (95); the transaction hash
  returned is a SHA-256 of the receipt the caller supplied (102); the Merkle
  check is true whenever any ballot exists (239-241); the tally check is the
  constant `True` (247); `_verify_homomorphic_computation` returns `True`
  (480-487); `_verify_zero_knowledge_proof` (421, no caller found) takes the
  verification key out of the proof it is checking (440).
* **Administration.**  In `legacy/backend/api/admin.py`, creating an election
  generates the election key and trustee shares on a local object that is
  dropped when the handler returns (396-397, 409-410); closing an election
  changes nothing (comment at 547-548); the backup endpoint returns a
  fabricated "completed" backup with a fixed size (757-769).
* **Sample data at start-up.**
  `legacy/backend/core/secure_database.py:807-876` inserts a sample election
  and 25 sample voters when the database is empty, and
  `legacy/backend/main.py:216-217` calls it at start-up.

### 3.4 "Zero-knowledge" proofs (Critical)

* **The values fed to the proof system are hash stand-ins.**  In
  `legacy/backend/zk_voting_system.py` the commitment is a SHA-256 (127-128,
  228-230), the "Merkle root of eligible voters" is a SHA-256 of a fixed label
  and the ballot id (134, 177), the Merkle path is all zeros (149-150), every
  voter is at position 0 (147), and public inputs are cut to 64 bits
  (138-141, 180-183).  Nothing ties a proof to a list of eligible voters.
* **The prover is the server.**  `cast_anonymous_vote(choice,
  voter_private_key, ...)` (`legacy/backend/zk_voting_system.py:200-206`) and
  the circuit inputs `voterPrivateKey` and `voteChoices`
  (`legacy/backend/core/crypto/zero_knowledge.py:248-250`) are handled on the
  server.  By design the server would hold both the voter's key and the
  choice.  In the wired path no voter key exists at all: the browser has none
  (3.2) and `main.py` passes the voter identifier in its place.
* **The proof system is an external tool chain, and cannot produce a proof.**
  `legacy/backend/core/crypto/zero_knowledge.py` is not a hash stand-in: it
  runs the external programs `circom` and `snarkjs` (111-120, 156-189,
  338-346) and checks pairings with a third-party library (380-405).  But
  `generate_proof` creates an empty temporary witness file (324-325), builds a
  witness command it never runs (329-332), and then asks for a proof over the
  empty file (338-346).  The trusted setup is done locally by one party
  (156-189), and a parameters file is downloaded at run time from the address
  at line 222 with no integrity check (217-231).
* **The circuit.**  `legacy/circuits/voter_eligibility/voter_eligibility.circom`
  declares version 2.0.0 (1) but uses the older `signal private input` syntax
  (24-29); assigns one signal twice (70, 77); has a `main` component that
  declares no public inputs (131); and includes a library from a
  `node_modules` directory (3-5) that `legacy/package.json` does not list
  (its only development dependency is at 37-39).  The circuit was not
  compiled (no compiler here).
* **Trusted setup ceremony.**  `legacy/backend/core/trusted_setup.py` also
  runs `snarkjs` through `subprocess` (241-248, 300-305, 323-327, 400-407).  It
  was not analysed further.

### 3.5 Blind signatures (Critical)

* **Textbook RSA.**  `legacy/backend/core/crypto/blind_signatures.py` blinds
  the SHA-256 digest taken as an integer (152, 161), signs with a bare modular
  exponentiation and no padding or range check (175-184), and verifies by the
  bare inverse (257-261).  Raw RSA is multiplicative: the product of two
  signatures is a valid signature on the product of the two messages, and the
  value 1 is a valid signature on the message 1 *(replica of the arithmetic)*.
* **No blindness.**  `complete_voting_flow`
  (`legacy/backend/core/crypto/blind_signatures.py:406-432`) performs the
  voter's blinding, the authority's signing and the unblinding in one server
  process, given the plain choices and the session id
  (`legacy/backend/api/voting.py:141-145`).  The step called authorization
  authorizes nothing (`legacy/backend/api/voting.py:201-202`).
* **Other.**  In `legacy/backend/core/crypto/blind_signatures.py`: used
  tokens are kept only in memory (275); "timestamps" are random numbers (193,
  345); the function that claims to verify the scheme's properties returns
  `True` (487-500); the key object can export its private key unencrypted
  (41-51).

### 3.6 Homomorphic encryption and `pickle` (High)

* **`pickle` as the ciphertext format.**
  `legacy/backend/core/crypto/homomorphic_encryption.py` imports `pickle`
  (15) and calls `pickle.loads` on base64 "ciphertext" strings at 164, 181,
  186, 340 and 482 (`pickle.dumps` at 144, 526, 649).  Unpickling data from an
  untrusted source runs code chosen by that source.  Strings of this type are
  accepted from clients (`legacy/backend/api/voting.py:77`, `:248-250`) and read
  back from storage (`legacy/backend/zk_voting_system.py:399-411`).
  **Limit of this finding:** no call path was found in this snapshot that
  passes a client-supplied or stored string into those `pickle.loads` calls;
  the functions that contain them are called only inside the module, on values
  the server just created.  It is a dangerous format one call away from being
  exploitable, not a demonstrated remote code execution.
* **Encryption does not protect or count anything.**  In
  `legacy/backend/core/crypto/homomorphic_encryption.py` the format check for
  a ballot is "not empty" (540-545), and `cast_vote` encrypts on the server
  from plain choices (580-595).  `legacy/backend/zk_voting_system.py:299-300`
  generates a new key pair for each vote and keeps no reference to it, so
  those ciphertexts cannot be decrypted or added up by anyone; the fallback
  path derives keys from a master key that is regenerated in every process
  (78, 92-94).
* `legacy/backend/core/crypto/homomorphic_encryption.py:10` also imports
  `random`; no use of it was found in that file.

### 3.7 Threshold decryption (Critical)

All in `legacy/backend/core/crypto/homomorphic_encryption.py`:

* **Each "partial decryption" is a full decryption** with the complete private
  key, held by the same object (346-349; the comment at 347-348 says so).
* **The proof proves nothing.**  It is a SHA-256 over the trustee number, the
  result and the share (355), checked by a verifier that holds every share
  (381-390).
* **The sharing is wrong.**  Shares of the primes `p` and `q` are computed
  modulo `p` and `q` themselves (261-286), so the secret term vanishes.
  Recombination requires the interpolated value to equal `p` (477), which a
  value reduced modulo `p` never does *(replica: 0 of 200 trials)*, so
  combining always raises (491, 495).  Had it passed, the final step would
  still use the complete key (485).
* **A single dealer** generates the key and every share and keeps them
  (245-247, 310); the key object can export `p` and `q` (49-52).

### 3.8 Blockchain (Critical)

All in `legacy/backend/core/blockchain.py` unless another file is named:

* **One process, one JSON file.**  The chain is a Python list (60) saved to a
  JSON file; there are no signatures, no peers that validate and no consensus.
  "Mining" searches for four leading zero hex digits (65, 135-139).
* **Honest blocks fail validation.**  The block hash is computed over the
  whole block including its own `hash` field (113-116).  The mining loop
  (135-139) therefore leaves a hash that was computed over the previous
  attempt's value, and `is_chain_valid` (177-191) recomputes over the final
  value and gets something else.  *(replica at difficulty 1, 2 and 4: a chain
  with only the genesis block is valid; after one honestly mined block it is
  not.)*
* **Loading trusts the file.**  The chain file is loaded without validation
  and load errors are swallowed (77-87), after which a new genesis block
  overwrites the file (74-75, 110).  Transactions are accepted without any
  signature or validity check (143-155).
* **Many chains at once.**  Request handlers create a new service object each
  time (`legacy/backend/api/voting.py:242-244`, `:328-330`, `:428-430`;
  `legacy/backend/api/verification.py:79-81`), each with its own pending list
  writing to the same file.

### 3.9 Secrets, default credentials and configuration (Critical)

No value is quoted here; see section 2 for what to do about them.

* **Hard-coded keys.**  `legacy/backend/core/config.py:27-29` assigns literal
  defaults to the application secret, the encryption key and the JWT signing
  secret, on a plain model class (13) with no loading from the environment
  anywhere in the file.  Line 30 selects a symmetric JWT algorithm.  In
  `legacy/backend/api/auth.py` that secret signs session tokens whenever the
  asymmetric signer fails (405-412), is the only check at 562 and 597, and is
  the fallback whenever the asymmetric check fails (686-690).  A token signed
  with the published secret is therefore accepted.
* **Default administrator passwords.**
  `legacy/backend/core/database.py:125-159` creates a super-administrator with
  a password literal (136) and writes it to the log (156-159).
  `legacy/initialize_production_security.py:62-81` defines three
  administrator accounts with password literals (66, 72, 78), uses them again
  at 170 and 212, and prints API keys (351) and a default password (354).
* **A public endpoint that publishes the default credentials.**  The root
  route (`legacy/backend/main.py:1175`) needs no authentication and returns a
  default administrator user name and password in its JSON (1202-1206).
* **Generated password written to disk and logged.**
  `legacy/backend/security_service.py:274-304` (see section 2).  The same file
  uses fixed salts (179, 217, 256).
* **Keys at rest.**  `legacy/backend/core/key_management.py:165-181` writes
  the master key, which encrypts all other keys, unencrypted to a file next to
  them (path at 141); private keys are serialized without encryption at 254
  and 275 before being wrapped with that key.  (This file was only read in
  part.)
* **Container and proxy.**  `legacy/backend/Dockerfile` pipes a downloaded
  script into a shell (25), installs unpinned global packages (29), generates
  a private key while building the image, which leaves it in an image layer
  (56-58), and starts the server in auto-reload mode (81).
  `legacy/nginx/nginx.conf:15` listens on plain HTTP only.
* **Debug defaults.**  `legacy/backend/core/config.py:19` and `:23` default to
  debug mode on all interfaces.  The global error handler returns exception
  text to the client in debug mode (`legacy/backend/main.py:1573-1582`), and
  the CORS setup allows credentials with all methods and headers (272-278).
* **Checked and clean.**  The JSON configuration files under `legacy/`
  (`node_config.json`, `node_config_1.json`, `network_config.json`,
  `dashboard_config.json`) hold no secret values (key fields are `null`:
  `legacy/node_config.json:21`, `legacy/node_config_1.json:26`).  They were
  checked by structure only.

### 3.10 Shutdown endpoints (High)

Each endpoint below stops a server process.

* `legacy/blockchain_node_dashboard.py`: `/api/shutdown` (105, handler
  405-419) has no authentication and no address check, the server listens on
  all interfaces (114), and the handler forwards a shutdown request to the
  node (410).  The node address defaults to a local one (69), so the forwarded
  request passes the node's local-address check below: anyone who can reach
  the dashboard can stop the node.
* `legacy/blockchain_node.py`: `/shutdown` (handler at 302, route at 396) has
  no authentication; its only check is that the caller's address is local
  (306-308), while the server listens on all interfaces (400).
  `legacy/network_dashboard.py` has the same pattern (137, 666-669; default
  bind address at 91).
* `legacy/network_coordinator.py:467-512`: `/shutdown` is guarded only by a
  list of administrator addresses (472, 525-528); the server listens on all
  interfaces (516).
* `legacy/backend/main.py:1492-1518`: `/internal-shutdown` has no
  authentication dependency.  Its address check (1496-1497) uses
  `get_client_ip`, which falls back to trusting the client-supplied
  forwarding headers whenever the rate limiter raises (126-145), and the rate
  limiter itself takes the left-most forwarded address when the direct peer
  is a trusted proxy (`legacy/backend/core/secure_rate_limiter.py:246-255`).
* For comparison, `/shutdown` in `legacy/backend/main.py:1520-1524` does
  require a permission (defined at 194).

### 3.11 CI and test configuration (Medium)

* **The workflow could not pass.**  `legacy/ci.yml.txt` is the file that was
  `.github/workflows/ci.yml` on `main`.  It was not run; the paths it uses
  were compared with the tree of `main`.  It installs from a
  `requirements.txt` in the repository root (32, 74, 132 and five more jobs)
  that does not exist (only `backend/requirements.txt` does).  It runs
  `test_cross_platform.py` from the root (84, 227); the file is under
  `tests/`.  It uses `backend/tests/` (141), `npm ci` with no lock file
  (163), `docker-compose build` with no compose file (188), a `frontend`
  image with no Dockerfile (200), and test files and directories at 223, 281,
  332 and 394 that do not exist.  Line 358 imports the application, which
  cannot be imported (3.1).
* **Steps that cannot fail.**  In `legacy/ci.yml.txt` the security scans end
  in `|| true` (37-38), and the final status job runs always and only prints
  (418-424).
* **pytest configuration.**  `legacy/pytest.ini` starts with the section
  header `[tool:pytest]` (1), which is the form for `setup.cfg`; a
  `pytest.ini` needs `[pytest]`.  It also defines `addopts` twice (14 and
  52): pytest's own INI parser (`iniconfig`) rejects the file with a
  duplicate-name error at line 52.  Its options for time-outs (49) and
  parallel runs (52) need plugins that `legacy/backend/requirements.txt` does
  not list.
* **Dependencies.**  `legacy/backend/core/crypto/blind_signatures.py:19`
  imports a package that the requirements file does not list; the Dockerfile
  installs it separately (`legacy/backend/Dockerfile:43`).
  `legacy/tests/run_tests.py:29` runs commands through a shell.

## 4. Status of the leads this audit started from

| Lead from the earlier pass | Verdict | Where |
|---|---|---|
| `auth.py` has a syntax error near line 695 and `main.py` imports it | Confirmed | 3.1 |
| `main.py` imports a module that does not exist | Corrected: the module file exists; the *name* imported from it does not, and other imports fail too | 3.1 |
| Votes can be linked to voters in the API | Confirmed: the server receives identity and plain choice together; the receipt endpoint is written to return the voter identifier, but the field is not set by the handler in this snapshot | 3.2 |
| Votes can be linked to voters in the audit log | Confirmed | 3.2 |
| Votes can be linked to voters in the database schema | Confirmed for the SQLite schema (its writer is never called); in `init.sql` only by matching timestamps | 3.2 |
| The tally fabricates numbers with `random` | Confirmed | 3.3 |
| The "zero-knowledge" code is SHA-256 stand-ins | Partly: the inputs are stand-ins; the prover is a real external tool chain that this code cannot drive to a proof | 3.4 |
| The server receives the voter's private key and choice | Choice: confirmed.  Key: by design only; in the wired path no voter key exists | 3.2, 3.4 |
| Blind signatures are textbook RSA | Confirmed | 3.5 |
| `pickle.loads` on stored or client-supplied data | Partly: `pickle` is the ciphertext format and such strings come from clients and storage, but no reachable call path was found | 3.6 |
| Threshold decryption is not real | Confirmed | 3.7 |
| The blockchain is a single-process JSON list whose block hash includes itself, so honest blocks fail validation | Confirmed | 3.8 |
| Secrets and default admin passwords are hard coded in configuration files | Confirmed for the Python configuration and set-up code; the JSON configuration files are clean | 3.9 |
| Unauthenticated shutdown endpoints | Confirmed: one with no check at all, the others with address checks only | 3.10 |
| The CI workflow could not pass | Confirmed by comparing paths; not run | 3.11 |
| The pytest configuration had a wrong section header | Confirmed, and it has a second error | 3.11 |

Findings that were not among the leads: the undefined annotation names and the
caller/callee mismatches (3.1); the always-rejecting second voting path (3.1);
the results endpoint that credits the first candidate and the always-zero
count (3.3); the fabricated verification, close and backup endpoints and the
sample voters inserted at start-up (3.3); the public endpoint that returns
default credentials and the JWT fallback (3.9); the dashboard that relays
shutdown requests past the node's address check (3.10).

## 5. Why nothing was salvaged

The defects are not local.  The design puts the voter's identity, the plain
choice and every key in one server process, and adds cryptographic vocabulary
around that.  Fixing the syntax error and the imports would produce a running
system that records who voted for what and reports invented results.  MediVote
2 therefore starts from a different design (section 7) and imports nothing
from `legacy/`.

## 6. Not verified

* **Anything that needs running legacy code.**  Third-party packages the
  legacy code depends on (web framework, Paillier and pairing libraries) and
  the external `circom` and `snarkjs` programs are not installed here, so
  nothing was imported or run.  Not verified in particular: whether the
  circuit compiles; the pairing check and its point handling
  (`legacy/backend/core/crypto/zero_knowledge.py:380-423`); whether the import
  at `legacy/backend/main.py:48` succeeds; the SQL schema against a real
  database; the legacy tests; a real run of the legacy CI workflow.
* **Contents of the files listed in section 2.**  Deliberately not opened.
  Their paths, their presence on `main` and their absence from this branch
  were checked with git.
* **Whether the GitHub action versions pinned in `legacy/ci.yml.txt` still
  run.**  Not checkable offline.
* **Files read only in part or only searched:**
  `legacy/start_medivote_background.py`, and under `legacy/backend/core/`:
  `key_integration.py`, `key_management.py`, `jwt_security.py`,
  `auth_service.py`, `auth_models.py`, `session_manager.py`,
  `input_validator.py`, `error_handler.py`, `trusted_setup.py`, `security.py`
  and `identity/verifiable_credentials.py`; most of the front-end HTML and
  JavaScript; the bodies of the network coordinator and dashboards outside
  the shutdown handlers; the legacy tests; the legacy documents under
  `legacy/docs/`.  The absence of a finding for those files means nothing.

## 7. What replaces it in MediVote 2

This table points at the design in [`ARCHITECTURE.md`](ARCHITECTURE.md).  It
says what the design specifies, not that each part is finished.

| Legacy (section above) | MediVote 2 | Section of `ARCHITECTURE.md` |
|---|---|---|
| Server receives identity and plain choice; voter identifier stored and logged with the vote (3.2) | A ballot carries no voter identity and has no sender; the voter's key stays with the voter | 1 (goal 1), 2, 5 (step 4) |
| Session-based eligibility; "nullifier" is a hash of the voter identifier (3.2, 3.4) | Linkable ring signature over the public roll; the key image is the nullifier | 3 (layer 1), 5 (steps 3 and 4) |
| Proofs that depend on an external tool chain, a trusted setup and hash stand-ins (3.4) | Sigma protocols with Fiat-Shamir over the whole statement; no trusted setup | 1 (goal 5), 3 (layer 3), 7 |
| Textbook RSA blind signatures run by the server (3.5) | Not used; eligibility is the ring signature | 3 (layer 1) |
| One dealer holds the election key; "threshold" decryption with the full key (3.6, 3.7) | Distributed key generation, threshold t of n, decryption shares with proofs | 3 (layers 2 and 3), 5 (steps 2 and 5) |
| Random and constant tallies (3.3) | Counting rules as pure functions; the chain computes the result deterministically | 4, 5 (step 6), 6 |
| Verification endpoints that return constants (3.3) | `medivote audit verify` replays an election from the chain's blocks and re-checks every signature, proof and tally | 1 (goal 3), 3 (layer 6) |
| Single-process JSON list; hash includes itself; nothing validated on load (3.8) | Byzantine fault tolerant consensus; hash-chained blocks with a Merkle root and a state root; tagged hashes | 3 (layers 4 and 5), 7 |
| Hard-coded secrets, default passwords and a default super-administrator account (3.9) | Five roles with separate keys; keys at rest encrypted with scrypt and AES-256-GCM | 2, 3 (layers 7 and 8) |
| `pickle`, loose parsing and `random` (3.3, 3.6) | One canonical encoding, strict decoding, size limits; no `pickle`, `eval` or floats; secrets from `secrets` | 3 (layer 9), 7 |
| Backup endpoint that reports a backup it did not make (3.3) | Encrypted, signed, chunked, replicated archives; restore re-verifies the chain | 3 (layer 10) |
| Large dependency set plus external binaries (3.4, 3.11) | Python standard library plus `cryptography` | 1 (goal 5) |
| Address-checked or open shutdown endpoints (3.10) | Not specified yet: the node and its HTTP API appear in the code map only.  Requirement to carry over: no process-control endpoint without authentication | 6 |
| CI that could not pass; broken pytest configuration (3.11) | `.github/workflows/ci.yml` and the pytest settings in `pyproject.toml`; see [`CONTRIBUTING.md`](../CONTRIBUTING.md) | not covered there |
