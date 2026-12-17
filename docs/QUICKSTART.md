# MediVote 2 quickstart: two elections, typed by hand

This walks through two complete elections on one machine, from an empty
directory to a result that someone else has re-checked: keys, a chain of
four nodes, an election with three trustees (any two can decrypt) and five
voters, the count, and the audit.  The first election uses the ballot mode
`encrypted_ranking`, the second the mode `pairwise`.

Every command is complete: paste the blocks in order into one terminal
(a POSIX shell such as `bash`), except the four `medivote node run`
commands, which each need a terminal of their own.

This is a rehearsal on one machine, with one person playing every role.
Each step says **who** does it in a real election and **what must be kept
secret or backed up** from that moment.  A real election must not have all
the keys on one machine: whoever holds them all can read every ballot.

A program runs exactly these commands (`python3 examples/local_election.py`
shows them running, `tests/integration/test_walkthrough.py` checks them).
The last section says what the program changes.

## Before you start

Install the package once, so that the `medivote` command exists (Python
3.11 or newer; replace the path with where the repository is):

```sh
python3 -m pip install /path/to/MediVote
```

Then make an empty directory, go into it, and check that the command answers:

```sh run
medivote --version
```

**Passwords.**  Every key file is encrypted under a password.  The commands
below ask for it at a prompt that shows nothing while you type; a new
password is asked for twice.  The trustee commands ask for three: the
signing key's, the transport key's and the state file's.  For scripts each
prompt has two other forms: `--password-file FILE` (the first line of a
file; keep that file readable by its owner only, and never beside the key
file) and `--password-env VAR` (an environment variable; for tests only,
because other programs of the same user can read it).  The trustee
commands also have `--transport-password-file`, `--transport-password-env`,
`--state-password-file` and `--state-password-env`.  A password is never
given as an argument.

## Part 1: an election with `encrypted_ranking` ballots

### 1. Make the keys

*Who: each person makes their own key on their own machine, and gives the
others only the public key that the command prints.*

```sh run
mkdir -p keys
for N in 1 2 3 4; do
  medivote keys new --kind validator --out keys/validator$N.key
done
medivote keys new --kind admin --out keys/admin.key
medivote keys new --kind registrar --out keys/registrar.key
for N in 1 2 3; do
  medivote keys new --kind trustee-sign --out keys/trustee$N-sign.key
  medivote keys new --kind trustee-transport --out keys/trustee$N-transport.key
done
for N in 1 2 3 4 5; do
  medivote keys new --kind voter --out keys/voter$N.key
done
```

Four validators run the nodes; the administrator creates elections; the
registrar decides who may vote; each trustee has two keys (one to sign, one
to receive its share of the election key); each voter has one.

*Secret from now on: every `.key` file and its password.  Back each file up
(the file is encrypted; the backup is useless without the password, and the
password is useless without the file, so keep them apart).  A lost key
cannot be replaced: validators and the administrator are fixed in the
genesis document, the registrar and the trustees in the election
definition.  The command makes each key file readable by its owner only.*

The public keys are needed below.  `medivote keys show FILE` prints one;
these lines keep each in a shell variable:

```sh run
V1=$(medivote keys show keys/validator1.key | sed -n 's/^public key: //p')
V2=$(medivote keys show keys/validator2.key | sed -n 's/^public key: //p')
V3=$(medivote keys show keys/validator3.key | sed -n 's/^public key: //p')
V4=$(medivote keys show keys/validator4.key | sed -n 's/^public key: //p')
ADMIN=$(medivote keys show keys/admin.key | sed -n 's/^public key: //p')
REGISTRAR=$(medivote keys show keys/registrar.key | sed -n 's/^public key: //p')
T1_SIGN=$(medivote keys show keys/trustee1-sign.key | sed -n 's/^public key: //p')
T1_TRANSPORT=$(medivote keys show keys/trustee1-transport.key | sed -n 's/^public key: //p')
T2_SIGN=$(medivote keys show keys/trustee2-sign.key | sed -n 's/^public key: //p')
T2_TRANSPORT=$(medivote keys show keys/trustee2-transport.key | sed -n 's/^public key: //p')
T3_SIGN=$(medivote keys show keys/trustee3-sign.key | sed -n 's/^public key: //p')
T3_TRANSPORT=$(medivote keys show keys/trustee3-transport.key | sed -n 's/^public key: //p')
```

Without a password `keys show` prints what the file claims.  In a real
election each person runs `medivote keys show --verify FILE` on their own
key and sends the public key over a channel the others trust.

### 2. Write the genesis document

*Who: one organiser, from the public keys the validators and the
administrator sent.  Everyone then compares the hash it prints.*

```sh run
medivote genesis init --chain-id quickstart --block-interval-ms 500 \
  --validator $V1 --validator $V2 --validator $V3 --validator $V4 \
  --admin $ADMIN --out genesis.json
medivote genesis show genesis.json
```

`--block-interval-ms 500` makes a block every half second so that the
steps below do not wait long; the default is 2000.  Do not copy it into a
real election without thought: an election's deadlines are counted in
blocks (the key ceremony must be complete 43,200 blocks after the election
is created, which is 24 hours at the default and 6 hours here), and a node
writes a block at every interval whether or not anything happened.
`genesis show` prints what the four validators mean for the chain: a block
needs three of them (`quorum power: 3`), so one may be down or dishonest
(`tolerated faulty power: 1`).

*Nothing secret.  Keep `genesis.json` for good and publish it: it is the one
thing every later check takes on trust.*

### 3. Set up the four nodes

*Who: each validator's operator, on that validator's machine, with the
genesis document and the addresses and public keys of the other three.*

Here all four are on this machine: node N listens for the other nodes on
port 2661N and answers clients (the HTTP API) on port 2662N.

```sh run
medivote node init node1 --genesis genesis.json --key-file keys/validator1.key \
  --p2p-port 26611 --rpc-port 26621 \
  --peer 127.0.0.1:26612:$V2 --peer 127.0.0.1:26613:$V3 --peer 127.0.0.1:26614:$V4
medivote node init node2 --genesis genesis.json --key-file keys/validator2.key \
  --p2p-port 26612 --rpc-port 26622 \
  --peer 127.0.0.1:26611:$V1 --peer 127.0.0.1:26613:$V3 --peer 127.0.0.1:26614:$V4
medivote node init node3 --genesis genesis.json --key-file keys/validator3.key \
  --p2p-port 26613 --rpc-port 26623 \
  --peer 127.0.0.1:26611:$V1 --peer 127.0.0.1:26612:$V2 --peer 127.0.0.1:26614:$V4
medivote node init node4 --genesis genesis.json --key-file keys/validator4.key \
  --p2p-port 26614 --rpc-port 26624 \
  --peer 127.0.0.1:26611:$V1 --peer 127.0.0.1:26612:$V2 --peer 127.0.0.1:26613:$V3
```

Each command asks for the password of the validator's key file and copies
the key into the node's directory under the same password.

*Secret: `nodeN/keys/validator.json` (a second copy of the validator key).
Back up: the whole `nodeN` directory once it runs; read
[`OPERATIONS.md`](OPERATIONS.md), section 5, before you ever start a node
from a restored copy.*

### 4. Start the nodes

*Who: each validator's operator.*

Open four more terminals in this directory and run one of these in each.
Each asks for its validator key's password, prints where it listens (a line
starting with `rpc:`) and keeps running:

```sh run
medivote node run node1
medivote node run node2
medivote node run node3
medivote node run node4
```

Back in the first terminal, note the nodes' addresses and ask two of them
how far the chain is:

```sh run
NODE1=http://127.0.0.1:26621
NODE2=http://127.0.0.1:26622
NODE3=http://127.0.0.1:26623
NODE4=http://127.0.0.1:26624
medivote node status node1
medivote node status --url $NODE4
```

The HTTP API has no encryption and no login.  It listens on this machine
only; `medivote node --help` says what is needed before other machines may
reach it.

### 5. Define the election and create it

*Who: the administrator, after the registrar and the trustees sent their
public keys.*

No command writes the definition: it is a JSON file with exactly these
thirteen entries.  The times are in milliseconds since 1970.  **Everything in
steps 5 to 8 must be on the chain before the opening time, or the election
fails for good**, and there is no command to open or close an election by
hand: it opens and closes by the clock of the blocks.  So choose the two
waiting times generously.  Here: twenty minutes to finish steps 5 to 8,
then five minutes of voting.

```sh run
SETUP_SECONDS=1200
VOTING_SECONDS=300
NOW=$(date +%s)
OPENS=$(( (NOW + SETUP_SECONDS) * 1000 ))
CLOSES=$(( (NOW + SETUP_SECONDS + VOTING_SECONDS) * 1000 ))
cat > election1.json <<EOF
{
  "allow_truncation": true,
  "ballot_mode": "encrypted_ranking",
  "candidates": ["Alice", "Bob", "Carol", "Dave"],
  "chain_id": "quickstart",
  "closes_at_ms": $CLOSES,
  "nonce": "${NOW}0000000000000000000000",
  "opens_at_ms": $OPENS,
  "registrar": "$REGISTRAR",
  "ring_size": 8,
  "tally_rule": "condorcet_irv",
  "threshold": 2,
  "title": "Quickstart election 1",
  "trustees": [
    {"name": "Trustee 1", "sign_key": "$T1_SIGN", "transport_key": "$T1_TRANSPORT"},
    {"name": "Trustee 2", "sign_key": "$T2_SIGN", "transport_key": "$T2_TRANSPORT"},
    {"name": "Trustee 3", "sign_key": "$T3_SIGN", "transport_key": "$T3_TRANSPORT"}
  ]
}
EOF
```

* `tally_rule` `condorcet_irv` is the default counting rule: the candidate
  who beats every other head to head wins; if there is none, an instant
  runoff decides.
* `allow_truncation` `true` lets a voter rank only some candidates, or none.
* `threshold` 2 of three trustees: any two can decrypt, one alone cannot.
* `ring_size` is the size of the groups a voter hides in; a roll smaller
  than it is one group.
* `nonce` is any 32 hexadecimal digits not used before on this chain (here
  the time followed by zeros).  It only makes the election's id unique.

The election's id is the hash of this file.  Every later command needs it,
and only the `--json` form of `election create` prints it:

```sh run
ELECTION=$(medivote election create --node $NODE1 --genesis genesis.json --config election1.json --key-file keys/admin.key --json | sed -n 's/^  "election_id": "\([0-9a-f]*\)",$/\1/p')
medivote election status --node $NODE1 --genesis genesis.json --election $ELECTION
```

*Nothing new is secret.  Publish `election1.json` and the id.  A definition
on the chain cannot be changed or withdrawn; a mistake means a new election.*

### 6. The key ceremony

*Who: the three trustees, each on their own machine, each running the same
command again and again until it says there is nothing to do.  It takes four
rounds: a trustee often has to wait for the other two.*

```sh run
mkdir -p trustee1 trustee2 trustee3
for ROUND in 1 2 3 4; do
  for N in 1 2 3; do
    medivote election trustee-step --node $NODE2 --genesis genesis.json --election $ELECTION \
      --key-file keys/trustee$N-sign.key --transport-key-file keys/trustee$N-transport.key \
      --state-file trustee$N/election1.state
  done
done
medivote election status --node $NODE2 --genesis genesis.json --election $ELECTION
```

The status now says `key ceremony complete`.  Nobody ever held the whole
election key: each trustee holds a share of it.

*Secret, and the most important backup of the election: each trustee's
state file (`trusteeN/election1.state`) and the password chosen for it at
the first step.  It holds the trustee's share.  The first step creates it;
back it up again when the ceremony is complete.  If two of the three state
files are lost, nobody can ever count this election.  If two trustees pool
theirs, they can read every ballot.*

### 7. Voters register; the registrar fills and seals the roll

*Who: each voter writes a roll entry from their own key and gives the file
to the registrar (it holds nothing secret).  The registrar checks, outside
this software, that each file comes from a person entitled to vote, adds
the entries and seals the roll.*

```sh run
mkdir -p roll1
for N in 1 2 3 4 5; do
  medivote election registration --election $ELECTION --voter-key-file keys/voter$N.key --out roll1/voter$N.json
done
medivote election roll-add --node $NODE3 --genesis genesis.json --election $ELECTION --key-file keys/registrar.key \
  roll1/voter1.json roll1/voter2.json roll1/voter3.json roll1/voter4.json roll1/voter5.json
medivote election roll-seal --node $NODE3 --genesis genesis.json --election $ELECTION --key-file keys/registrar.key --count 5
```

`--count 5` makes the seal refuse a roll that does not have exactly five
voters.  Give it always: a sealed roll cannot be opened again, and without
`--count` the command seals whatever is on the chain at that moment.

*The registrar's list of which person handed in which roll entry is not on
the chain; keep it if the roll may be questioned.*

### 8. The trustees' seed step

*Who: the trustees again (two are enough), with the same command as in the
ceremony.  Their parts decide, after the roll is sealed, how the voters are
grouped, so that nobody could arrange the groups.*

```sh run
for N in 1 2 3; do
  medivote election trustee-step --node $NODE4 --genesis genesis.json --election $ELECTION \
    --key-file keys/trustee$N-sign.key --transport-key-file keys/trustee$N-transport.key \
    --state-file trustee$N/election1.state
done
medivote election status --node $NODE4 --genesis genesis.json --election $ELECTION
```

The status is now `ready`: everything is in place, and the election waits
for its opening time.

### 9. Vote

*Who: each voter, on their own machine, with their own key.*

Wait until the election is open (this line asks every second):

```sh run
until medivote election status --node $NODE1 --genesis genesis.json --election $ELECTION | grep -q '^status: *open'; do sleep 1; done
```

A ballot is the candidates' names, best first.  Voter 1 ranks all four.
Voter 2 also ranks all four, from a file, which is better: arguments can
be seen by other users of the machine while the command runs.  Voter 3 ranks only
two.  Voter 4 casts a blank ballot.  Voter 5 ranks all four.

```sh run
medivote election vote --node $NODE1 --genesis genesis.json --election $ELECTION --voter-key-file keys/voter1.key Alice Bob Carol Dave
cat > ranking2.txt <<EOF
Alice
Carol
Bob
Dave
EOF
medivote election vote --node $NODE2 --genesis genesis.json --election $ELECTION --voter-key-file keys/voter2.key --ranking-file ranking2.txt
medivote election vote --node $NODE3 --genesis genesis.json --election $ELECTION --voter-key-file keys/voter3.key Bob Alice
medivote election vote --node $NODE4 --genesis genesis.json --election $ELECTION --voter-key-file keys/voter4.key --blank
medivote election vote --node $NODE1 --genesis genesis.json --election $ELECTION --voter-key-file keys/voter5.key Alice Bob Dave Carol
medivote election verify-vote --node $NODE2 --genesis genesis.json --election $ELECTION --voter-key-file keys/voter1.key
```

A key votes once and a ballot cannot be taken back or replaced.  The last
command is the voter's own check that the ballot is on the chain.  (Its
first line, `status of the election: setup`, is the status as last written
to the chain, which changes only when the election is counted or fails; use
`medivote election status` to see whether an election is open.)

*Secret: the ranking.  Delete a ranking file after voting (it is an
ordinary file that others may be able to read), and remember that in this
ballot mode every ballot is opened when the election is counted: the
rankings become public, without names, in the order in which the ballots
reached the chain.  Whoever knows in which order people voted can match
them, which is easy with five voters who vote one after another as here.*

### 10. The election closes

*Who: nobody.  It closes when a block's time reaches the closing time.*

```sh run
until medivote election status --node $NODE1 --genesis genesis.json --election $ELECTION | grep -q '^status: *closed'; do sleep 1; done
```

### 11. Decrypt

*Who: any two trustees (here 1 and 3), each with their keys and state file.*

```sh run
for N in 1 3; do
  medivote election decrypt --node $NODE2 --genesis genesis.json --election $ELECTION \
    --key-file keys/trustee$N-sign.key --transport-key-file keys/trustee$N-transport.key \
    --state-file trustee$N/election1.state
done
```

With the second trustee's shares the chain opens the ballots and counts
them: no person computes the result.

### 12. Read the result

*Who: anyone.*

```sh run
medivote election result --node $NODE3 --genesis genesis.json --election $ELECTION
medivote election result --node $NODE3 --genesis genesis.json --election $ELECTION --report
medivote election verify-vote --node $NODE3 --genesis genesis.json --election $ELECTION --voter-key-file keys/voter3.key --expect Bob Alice
```

The first prints the winner (`winner:   Alice`) and the counts.  The second
explains the count in plain words.  Its part headed **"Do the head-to-head
count and the instant runoff agree?"** says whether the ranked-choice
(instant runoff) winner and the head-to-head winner are the same person;
here it begins `Yes, they are the same person.`  When they differ, that
part names both and says which one the election's rule elected.  (For a
program: with `--json` the same fact is `winners_differ` inside `result`,
beside `irv_winner` and `condorcet_winner`.)  The third is voter 3 checking
that their ballot was counted and opened to the ranking they cast.

### 13. Audit on another machine

*Who: anyone with a copy of a node's blocks writes the record; anyone at all
re-checks it, with nothing but the record and a genesis document they trust.*

```sh run
medivote audit export --store node3/blocks --genesis genesis.json --election $ELECTION --out election1-record.json
```

The directory `auditor` stands for the other machine: it gets the two
files and nothing else, and the check talks to no node.

```sh run
mkdir -p auditor
cp genesis.json election1-record.json auditor
cd auditor
medivote audit verify --genesis genesis.json election1-record.json
cd ..
```

It prints `verdict: verified` and one line for every check; exit status 0
means every check passed.  [`AUDIT.md`](AUDIT.md) says what is checked.

### 14. Stop the nodes

*Who: each operator.*  Press Ctrl-C in each of the four node terminals (or
send the process SIGTERM, which is what `kill` does).  Each node prints
`stopped at height N` and ends with exit status 0.

```text stop-nodes
Ctrl-C        (in each of the four node terminals)
```

## Part 2: the same election with `pairwise` ballots

In this mode a ballot holds, encrypted, one answer for each pair of
candidates, with a proof that the answers form one complete ranking.  The
trustees decrypt only the totals: no single ballot is ever opened.  The
price: every voter must rank every candidate (no short or blank ballots),
at most ten candidates, and the default counting rule cannot be used
because it needs the rankings.  This election uses `ranked_pairs`.

The keys, the genesis document and the nodes are the ones from part 1.

### 15. Start the nodes again

In the four node terminals, as before.  Each goes on from the block it
stopped at.

```sh run
medivote node run node1
medivote node run node2
medivote node run node3
medivote node run node4
```

```sh run
medivote node status node2
```

### 16. Define and create the second election

*Who: the administrator.*

```sh run
NOW=$(date +%s)
OPENS=$(( (NOW + SETUP_SECONDS) * 1000 ))
CLOSES=$(( (NOW + SETUP_SECONDS + VOTING_SECONDS) * 1000 ))
cat > election2.json <<EOF
{
  "allow_truncation": false,
  "ballot_mode": "pairwise",
  "candidates": ["Alice", "Bob", "Carol", "Dave"],
  "chain_id": "quickstart",
  "closes_at_ms": $CLOSES,
  "nonce": "${NOW}0000000000000000000000",
  "opens_at_ms": $OPENS,
  "registrar": "$REGISTRAR",
  "ring_size": 8,
  "tally_rule": "ranked_pairs",
  "threshold": 2,
  "title": "Quickstart election 2",
  "trustees": [
    {"name": "Trustee 1", "sign_key": "$T1_SIGN", "transport_key": "$T1_TRANSPORT"},
    {"name": "Trustee 2", "sign_key": "$T2_SIGN", "transport_key": "$T2_TRANSPORT"},
    {"name": "Trustee 3", "sign_key": "$T3_SIGN", "transport_key": "$T3_TRANSPORT"}
  ]
}
EOF
ELECTION2=$(medivote election create --node $NODE1 --genesis genesis.json --config election2.json --key-file keys/admin.key --json | sed -n 's/^  "election_id": "\([0-9a-f]*\)",$/\1/p')
```

### 17. Ceremony, roll and seed

*Who: the trustees, the voters and the registrar, as in steps 6 to 8.  A
trustee needs a new state file for every election, and a voter a new roll
entry: neither is valid for another election.*

```sh run
for ROUND in 1 2 3 4; do
  for N in 1 2 3; do
    medivote election trustee-step --node $NODE2 --genesis genesis.json --election $ELECTION2 \
      --key-file keys/trustee$N-sign.key --transport-key-file keys/trustee$N-transport.key \
      --state-file trustee$N/election2.state
  done
done
mkdir -p roll2
for N in 1 2 3 4 5; do
  medivote election registration --election $ELECTION2 --voter-key-file keys/voter$N.key --out roll2/voter$N.json
done
medivote election roll-add --node $NODE3 --genesis genesis.json --election $ELECTION2 --key-file keys/registrar.key \
  roll2/voter1.json roll2/voter2.json roll2/voter3.json roll2/voter4.json roll2/voter5.json
medivote election roll-seal --node $NODE3 --genesis genesis.json --election $ELECTION2 --key-file keys/registrar.key --count 5
for N in 1 2 3; do
  medivote election trustee-step --node $NODE4 --genesis genesis.json --election $ELECTION2 \
    --key-file keys/trustee$N-sign.key --transport-key-file keys/trustee$N-transport.key \
    --state-file trustee$N/election2.state
done
medivote election status --node $NODE4 --genesis genesis.json --election $ELECTION2
```

*Secret and to back up: the three new state files `trusteeN/election2.state`.*

### 18. Vote, close, decrypt

*Who: the voters; then nobody; then two trustees (here 2 and 3).*

```sh run
until medivote election status --node $NODE1 --genesis genesis.json --election $ELECTION2 | grep -q '^status: *open'; do sleep 1; done
medivote election vote --node $NODE1 --genesis genesis.json --election $ELECTION2 --voter-key-file keys/voter1.key Alice Bob Carol Dave
medivote election vote --node $NODE2 --genesis genesis.json --election $ELECTION2 --voter-key-file keys/voter2.key Bob Carol Alice Dave
medivote election vote --node $NODE3 --genesis genesis.json --election $ELECTION2 --voter-key-file keys/voter3.key Carol Bob Alice Dave
medivote election vote --node $NODE4 --genesis genesis.json --election $ELECTION2 --voter-key-file keys/voter4.key Bob Alice Carol Dave
medivote election vote --node $NODE1 --genesis genesis.json --election $ELECTION2 --voter-key-file keys/voter5.key Dave Carol Bob Alice
until medivote election status --node $NODE1 --genesis genesis.json --election $ELECTION2 | grep -q '^status: *closed'; do sleep 1; done
for N in 2 3; do
  medivote election decrypt --node $NODE2 --genesis genesis.json --election $ELECTION2 \
    --key-file keys/trustee$N-sign.key --transport-key-file keys/trustee$N-transport.key \
    --state-file trustee$N/election2.state
done
```

### 19. Result

```sh run
medivote election result --node $NODE4 --genesis genesis.json --election $ELECTION2
medivote election result --node $NODE4 --genesis genesis.json --election $ELECTION2 --report
medivote election verify-vote --node $NODE4 --genesis genesis.json --election $ELECTION2 --voter-key-file keys/voter5.key
```

The winner is Bob, who beats each of the others head to head.  The report
has the head-to-head table; it cannot show an instant runoff, because in
this mode nobody ever sees a ranking.  For the same reason `verify-vote`
can tell a voter that their ballot is on the chain and inside the count,
but not what it held.

### 20. Stop the nodes, then audit from a stopped node

```text stop-nodes
Ctrl-C        (in each of the four node terminals)
```

```sh run
medivote audit export --store node4/blocks --genesis genesis.json --election $ELECTION2 --out election2-record.json
cp election2-record.json auditor
cd auditor
medivote audit verify --genesis genesis.json election2-record.json
cd ..
```

## What to keep, and where it was made

| File | Made in step | Secret? | If it is lost |
| --- | --- | --- | --- |
| `keys/*.key` and their passwords | 1 | yes | that role cannot act; no replacement without a new chain (validator, administrator) or a new election (registrar, trustee) |
| `genesis.json` | 2 | no; publish it | nothing can be checked |
| `nodeN/` | 3, grows while the node runs | `nodeN/keys` is | the node must be rebuilt from a backup; see `OPERATIONS.md` |
| `election1.json`, `election2.json` | 5, 16 | no | they are also on the chain |
| `trusteeN/electionK.state` and its password | 6, 17 | yes | with fewer than two left, the election cannot be counted |
| `roll1/`, `roll2/` | 7, 17 | no | they are also on the chain |
| a ranking file such as `ranking2.txt` | 9 | yes; delete it after voting | nothing |
| `election1-record.json`, `election2-record.json` | 13, 20 | no; publish them | export them again from any node's blocks |

## What the program changes when it runs this document

`examples/local_election.py` reads this file and runs every block marked
`sh run`, in order, in a new empty directory.  It changes four things and
nothing else:

1. `medivote` is run as `python3 -m medivote` from the repository, so
   nothing has to be installed.
2. No prompt can be answered by a program, so every password comes from one
   environment variable: `--password-env MEDIVOTE_QUICKSTART_PASSWORD` (and
   `--transport-password-env`, `--state-password-env` for the trustee
   commands) is added to each command that asks for one.
3. The ports 26611 to 26614 and 26621 to 26624 are replaced by free ports
   that the system chooses.
4. `SETUP_SECONDS` and `VOTING_SECONDS` are set to 45 and 20 (the test may
   use other numbers), because a program types faster than a person.

Each `medivote node run` is started in the background and the program goes
on when the node has printed its `rpc:` line; at a `stop-nodes` block it
sends each node SIGTERM and checks that it ends with exit status 0.  The
test fails if a `medivote` command appears anywhere in this document and is
not run.
