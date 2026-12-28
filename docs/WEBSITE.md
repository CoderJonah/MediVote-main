# The website

`web/index.html` is a whole website for MediVote: a person can find an
election, vote, check their ballot, follow the count and read the result, and
an administrator and a registrar can do their part.  It is made of plain files.
There is nothing to build and nothing is loaded from another site.

The older page with everything in one long form is still there as
`web/plain.html`.  Both use the same code for keys, ballots and checks
(`web/ui/session.mjs`, `web/js/medivote/`).

**It is test software, like the rest of this project.**  Read
[`STATUS.md`](STATUS.md) first.  The site says the same on every screen.

## What each screen is for

| Screen | What a visitor can do there |
|---|---|
| Start | See the same ballots counted three ways, and start practice. |
| Elections, one election | Find an election and see how far it is. |
| Register | Make a key, save it as a file, and copy the line for the registrar. |
| Vote | Open the key, rank, read the ballot back, cast it, save the receipt. |
| Check a ballot | Find a ballot with its receipt, and see every check that was made. |
| Result | Read who won and why, and count the published rankings again on the visitor's own device. |
| Public record | See the trustees' steps, the ballots, and the commands for a full audit. |
| Organize | Write an election and sign it as administrator; add voters and close the list as registrar; make key files. |
| Trustee tools | Do a trustee's six steps, from the election key to the opening of the ballots. Real keys only on the trustee's own computer (below). |
| How it works, limits, network, who runs it | Read about it in plain words. |
| Test this device | Try everything a voter needs, with keys that are thrown away. |

## Trustees: the same site, on their own computer

A trustee's steps (the election key, the voters' groups, the opening of the
ballots) have a screen, `#trustee-<election id>`.  In practice it works
anywhere.  With real keys it works only when the page was loaded from the
trustee's own computer, that is from `localhost`, `127.0.0.1` or `[::1]`.

The reason: whoever serves a page can change it, and a changed page can keep
the keys that are opened in it.  If all the trustees of an election used one
website, whoever controls that site could collect enough keys to read every
ballot, and nobody would see it.  Having several trustees is meant to make that
impossible.  So the public site explains this and asks for no key.  A site that
was changed could ask anyway: tell trustees never to open their key files on a
page that does not come from their own computer.

What a trustee does instead:

1. Run a node of the network on the computer with the key files.  It need not
   be a validator.
2. Set `rpc.static_dir` in its `config.json` to a copy of `web/` that has the
   network's `site.json` and genesis file, taken from the program and not from
   the public site.
3. Open `http://127.0.0.1:26657/#trustee-<election id>` (the port is
   `rpc.port`).

The page reads everything a key touches with a proof under a block the
validators signed.  It opens ballots only from a state at or after the block
that closed the election.

The trustee saves one file per election before the first step and opens it once
to show that it was saved.  It is the state file of `medivote election
trustee-step`, so a trustee can go on with the command, or come from it, at any
step.  It cannot be made again.

## Practice

"Try a practice election" loads `web/practice/chain.json`, a small chain with
seven made-up elections, one in every state an election can be in.  It runs
inside the page: votes, organizer steps and counts are done there with the same
code as in a real election, and nothing is sent anywhere.  A dark strip at the
top of every screen says so.

The recording is made by the real Python code:

```
python tools/record_practice_chain.py           # make it again
python tools/record_practice_chain.py --check   # check the one that is there
```

The keys in that file are public on purpose.  They open nothing but the
practice chain.

## Settings: `web/site.json`

```
{
  "version": 1,
  "operator": {"name": "Example Club", "describes_itself": "a chess club"},
  "source": "https://example.org/source",
  "network": {
    "name": "Example Club elections",
    "genesis": "genesis.json",
    "genesis_hash": "64 characters: the fingerprint of the genesis file",
    "node": ""
  }
}
```

* `operator` is shown on "Who runs this site".  Say truthfully who it is, above
  all when the operator is a party, a candidate or anyone else who may care
  about a result.
* `network` is `null` until there is one.  Then the site offers practice, and a
  visitor can still connect by hand with a genesis file.
* `genesis` is a file next to `web/index.html`.  `genesis_hash` is what
  `medivote genesis show` prints for it.  The site refuses a file with another
  fingerprint.
* `node` is empty when the node answers at the same address as the site.

Anything malformed is left out rather than guessed.

## Putting it online

The browser must load the site over https: without it there is no cryptography
in the page, and the site says so and does nothing.  The node has no TLS and no
sign-in of its own.  So something has to stand in front of it.

### The node serves the site

The simplest way, because the site and the node then share one address.

1. Copy `web/` without `web/tests/`, put the genesis file in it, and fill in
   its `site.json`.
2. In the node's `config.json` set `rpc.static_dir` to that directory and
   `rpc.allowed_hosts` to the name of the site.  The port is `rpc.port`.
3. Put a reverse proxy on the same machine that has a certificate for the name
   and passes everything on.  With Caddy, for example:

```
vote.example.org {
    reverse_proxy 127.0.0.1:26657
}
```

Use a node that is not a validator for this.  It then holds no key that signs
blocks.

### The files on a static host, the node elsewhere

A host such as Netlify can serve the files.  Requests for `/v1/` must still
reach a node.  Let the host pass them on, so that the browser sees one address.
On Netlify that is one line in a file named `_redirects`:

```
/v1/*  https://node.example.org/v1/:splat  200
```

The host then sees every request, including who asks about which ballot.  If the
browser is to talk to the node directly instead, three things have to change:
`node` in `site.json`, `connect-src` in the policy at the top of
`web/index.html`, and `rpc.cors_origin` of the node.

On a static host also send these headers with every file, because a page cannot
set the last part of the policy itself:

```
Content-Security-Policy: frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
```

### In both cases

* **Limit requests in the proxy.**  Behind a proxy the node cannot tell callers
  apart, so its own share per address does nothing.  Limit `POST /v1/txs` above
  all.
* **Keep fewer logs.**  The proxy's log ties a network address to a ballot.
  Decide what is kept and say so on the site.
* **Publish the fingerprint somewhere else too,** for example on paper.  A
  visitor who compares it does not have to trust the site for it.
* **Do the list in [`BROWSER_CHECKLIST.md`](BROWSER_CHECKLIST.md)** in every
  browser you mean to support.
* **If the name already has a website,** decide first which of the two gets the
  main address.  A name of its own for voting, such as `vote.example.org`, keeps
  both, and keeps the pages of a party or a club apart from the ballot.

None of these set-ups has been tried on a real host by this project.

## Design rules

* Gold is the only color, and it always means "this one".  Red and blue are
  not used.  Every state is also said in words.
* No name, logo or slogan of the operator on a ballot, a receipt, a result or
  the public record.  The footer links to "Who runs this site".
* Nothing is marked before the voter marks it, and the choices can be listed in
  a random order.
* The site claims only what the code does.  Its sentences about limits are in
  `web/site/words.mjs`; change them together with [`STATUS.md`](STATUS.md).
* No fonts, pictures or scripts from anywhere else, no cookies, and nothing is
  stored in the browser.

## Where things are

```
web/index.html, main.mjs, site.mjs    the frame, the start, and which screen shows
web/site.css, site.json               the look and the settings
web/site/core.mjs                     networks, addresses, shared pieces of a screen
web/site/views_*.mjs                  the screens
web/site/practice.mjs                 the practice node
web/site/roles.mjs                    keys and messages of administrators and registrars
web/site/trustee.mjs                  a trustee's steps, and what is proved before a key is used
web/js/medivote/trustee.mjs           a trustee's cryptography
web/site/count.mjs, pictures.mjs      counting on the device, and the drawings
web/site/words.mjs                    what the site says about states, rules and limits
```

## How it is tested

* `web/tests/site.test.mjs` opens every screen for every practice election on a
  stand-in document, votes, loses an answer on the way, uses wrong keys and
  runs an election from the first word to the count.
* `tests/integration/test_site_against_node.py` runs one whole election from the
  site's screens against a real node over HTTP.  One trustee does every step on
  the site; another starts there and goes on with the command's code.
* `tests/interop/test_js_trustee.py`: a JavaScript trustee among Python ones,
  each judging the other's messages.
* `tests/unit/test_site.py` compares the practice node with the Python code, and
  the site's words with every state, rule and failure the chain knows.
* `tests/unit/test_node_static.py` checks that the files do only what their
  security policy allows.

No test opens the site in a real browser.
