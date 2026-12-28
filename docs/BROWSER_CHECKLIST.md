# Browser checklist for the website and the plain voting page

The tests of this project run the page's code under Node.js with a stand-in for
the browser's document. No test here has ever opened the page in a real browser.
This list is what a person must check by hand, in each browser the election will
support. It takes about twenty minutes once a test node is running.  Parts 1 to 5 are
about the plain page (`web/plain.html`), part 6 about the website.

Do it again after every change to anything under `web/`, to
`medivote/node/static.py`, or to the headers in `medivote/node/rpc.py`.

Write down the browser, its version, the date, and every line that did not show
what it must show. One line that fails is a reason not to use the page.

## What you need

- A test chain with one election that is open for voting, and one that has a
  result. Never use a real election for this.
- The genesis file of that chain, a voter key file that is on the roll, and its
  password.
- A node started with the page: `medivote node run DATA_DIR --web-dir web`.
- The developer tools of the browser (F12), with the Console and the Network
  tab open, and "Disable cache" switched off.

In the table, "the address" means the node's address on this computer, for
example `http://127.0.0.1:8443/`. The plain page is at `plain.html` under it.

## Part 1: the page loads under its rules (2 minutes)

| # | Do this | You must see |
|---|---------|--------------|
| 1 | Open `<the address>plain.html`. | The heading "MediVote: cast your ballot". The line "This page needs JavaScript modules…" is gone. The red error box is empty. |
| 2 | Look at the Console. | No error and no warning. In particular no line that mentions "Content Security Policy", "refused to load", "refused to execute" or "MIME type". |
| 3 | In the Network tab, click the first request (the page itself) and read the response headers. | `Content-Security-Policy` begins with `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'`, and contains `form-action 'none'` and `frame-ancestors 'none'`. `X-Content-Type-Options: nosniff`. `Cache-Control: no-store`. `Referrer-Policy: no-referrer`. |
| 4 | Click a `.mjs` request and the `.css` request. | The same four headers on each. Content type `text/javascript; charset=utf-8` for `.mjs`, `text/css; charset=utf-8` for `.css`. Every request goes to the node's own address, none to another site. |
| 5 | Reload the page and look at the Network tab again. | Every file is fetched again from the node (status 200, not "from cache"). |
| 6 | Open `<the address>tests/ui.test.mjs`, then `<the address>tests/`, then `<the address>ui/`. | Each time a short "not found" answer (status 404). No file content and no list of files. |
| 7 | In the Console type `eval("1+1")` and press Enter. | An error that says the Content Security Policy forbids it. (If the browser's console is allowed to bypass the policy, type `document.body.appendChild(Object.assign(document.createElement("script"), {textContent: "window.x = 1"}))`, then `window.x`: it must be `undefined`.) |
| 8 | In the Console type `window.isSecureContext`, then `typeof crypto.subtle`, then `typeof crypto.getRandomValues`. | `true`, then `"object"`, then `"function"`. |

## Part 2: over plain http from another computer (1 minute)

Only if the node is reachable from a second computer over `http://` (not
`https://`); a node listens on this computer only unless it was started with
`--rpc-not-loopback`.

| # | Do this | You must see |
|---|---------|--------------|
| 9 | From the second computer open `http://<name or number of the node>:<port>/plain.html`. | In the error box, a sentence that begins "This page does nothing" and says that the browser does not give the page its cryptography (crypto.subtle), that browsers give it only over https or on this computer itself, and to open the page over https. |
| 10 | Try every button on the page. | Every button is greyed out and does nothing. No request leaves the page (Network tab) when you click. |

## Part 3: one vote, with the mouse (3 minutes)

| # | Do this | You must see |
|---|---------|--------------|
| 11 | Click "Genesis file". | The system's file window opens. It offers `.json` files. Choose the genesis file. |
| 12 | Type the address into "Node address" and press "Load the genesis file and connect". | The name of the chain, the fingerprint of the genesis file, the validators and the node's address. No error. Compare the fingerprint with the published one. |
| 13 | Paste the election id and press "Load the election". | The election's title and its candidates as plain text. A list of checks, each marked "verified", "not verified" or "FAILED". None is "FAILED". |
| 14 | Choose the key file, type a wrong password, press "Open the key file". | An error that says the password is wrong or the file is damaged. The password you typed is not shown anywhere on the page. |
| 15 | Type the right password and press "Open the key file". | "Your public key: …" and "This key is on the voter roll. Your ballot will hide among … voters". The password field is empty again. |
| 16 | Under "I need a new key" type a password of ten or more characters twice and press "Make a key and save its file". | The browser saves or offers to save one `.json` file. Both password fields are empty again. Open the file in a text editor: it has exactly the entries `cipher`, `ct`, `kdf`, `kind`, `n`, `nonce`, `p`, `public`, `r`, `salt`, `version`, and your password is not in it. Then open the first key file again (line 15) before you go on. |
| 17 | Rank two candidates, move one up and down, remove one, add it again. | The two lists and the sentence under them change at once and agree with each other. |
| 18 | Press "Review my ballot". | Your ranking in words, in the order you chose. "Cast my ballot" is still greyed out. |
| 19 | Change the ranking. | The review disappears, the tick box is cleared and greyed out, and "Cast my ballot" is greyed out. Press "Review my ballot" again. |
| 20 | Tick the box and press "Cast my ballot". | "Your ballot was sent and the node took it." and a receipt in the three fields of step 6. In the Network tab: one `POST` to `/v1/txs` on the node's own address. Click it: the request body holds no password and nothing called "secret". |
| 21 | Press "Save the receipt to a file". | The browser saves one `.json` file with exactly three entries: `election_id`, `tx_id`, `key_image`. |
| 22 | Press "Check that my ballot is on the chain". | A list of checks that ends with your key image being recorded, each marked "verified". |
| 23 | Press "Remove the key from this page", then press "Review my ballot". | "The key was removed from this page." The registration line is empty. "Cast my ballot" is greyed out. The review is refused with "Load or create your key first." Nothing is sent (Network tab). |
| 24 | Reload the page. | Every field is empty, the password fields too. Open Application (or Storage) in the developer tools: Local Storage, Session Storage, IndexedDB and Cookies of this address are all empty. |
| 25 | Load the election that has a result and press "Show the result". | A table of the count with a caption, the winner in words, and the explanation as headings and paragraphs. Candidate names appear as plain text everywhere. |

## Part 4: keyboard only (2 minutes)

Reload the page and put the mouse aside.

| # | Do this | You must see |
|---|---------|--------------|
| 26 | Press Tab again and again from the top of the page to the bottom. | Focus moves through every field and every button that is not greyed out, in the order they are on the page. You can always see where the focus is (a clear outline). Focus is never trapped. |
| 27 | Do lines 11 to 20 with Tab, Shift+Tab, Space and Enter only. | Everything can be done. The file windows open with Space or Enter. After you move a candidate, the focus is still on a button of that candidate, not back at the top of the page. |
| 28 | Zoom the page to 200 % (Ctrl and +). | Nothing is cut off and no text lies over other text. No sideways scrolling is needed to read a sentence. |

## Part 5: a screen reader (2 minutes)

With NVDA or JAWS (Windows), VoiceOver (macOS, iOS) or TalkBack (Android).

| # | Do this | You must hear |
|---|---------|---------------|
| 29 | Move through the page by headings. | One heading for the page, then "Before you start…" and "Step 1" to "Step 7", in order. |
| 30 | Move through the form fields. | Each field and each file chooser is announced with its label (for example "Password of the key file, password field"). No field is announced as only "edit" or "button". |
| 31 | Press "Load the election" with an empty election id. | The error is read out by itself, without you moving to it. |
| 32 | Rank a candidate and move it. | Each button says what it does and to whom (for example "Move Ada up"). The new ranking sentence is read out. |
| 33 | Review and cast a ballot. | The review is read out before you can cast. After casting, the sentence that the ballot was sent and taken is read out. |
| 34 | Show a result. | The table is announced with its caption, and its row and column headings are read with each number. |

## Part 6: the website (10 minutes)

Open the address itself. Do lines 35 to 42 and 47 on a phone as well, upright.

| # | Do this | You must see |
|---|---------|--------------|
| 35 | Look at the start page and the Console. | A gold band with a white (or, in dark mode, black) card that shows voters as dots. A strip at the top that says it is test software. No error in the Console. |
| 36 | Press the three buttons on the card. | The marked time and the sentence under it change each time: 8 PM, 10 PM, 6 PM. |
| 37 | Press "Try a practice election". | A list of seven elections and a dark strip that says "Practice". No request goes to `/v1/` (Network tab). |
| 38 | Vote in the open one with "Use a practice voter's key". | Each press on a choice moves it up into the numbered list. The arrows change the order. After "Cast my ballot" a box says "Your ballot is on the chain". |
| 39 | Press "Save my receipt", then load that file on "Check a ballot". | The browser saves one `.json` file. The same box appears again. |
| 40 | Go back to the election, press "Close voting now", then "Let the trustees open the ballots", then "See the result". | A winner in a gold box, bars for each pair, and a table of rounds. "Count on this device" says "Same result". |
| 41 | Turn the phone's or computer's dark mode on and off. | Every text stays readable, and nothing disappears. |
| 42 | Make the window as narrow as 360 pixels, and zoom to 200 %. | No sideways scrolling, except inside tables. Every button can still be pressed. |
| 43 | Open the menu with the keyboard, then press Escape. | It opens and closes, and the focus is back on the "Menu" button. |
| 44 | With a screen reader, rank three choices. | Each button says what it does ("Rank Playground second", "Move Playground up"). The new ranking is read out after each press. |
| 45 | Press "Leave", then open "Test this device" and start the test. | Four lines that begin with "Works", and "This device can vote". |
| 46 | On a node with a network in `site.json`, open "The network". | The name and the fingerprint of the genesis file, and a block number that grows. Compare the fingerprint with the published one. |
| 47 | In practice, open "Which day should the street market be?", press "Be a trustee", then "Be Practice trustee 1", then "Open my part of the ballots". | "This election is counted. Your work is done." |
| 48 | On a node of your own, open `http://127.0.0.1:26657/#trustee-` followed by an election's id. Then open the same election's trustee tools on the public site. | The first asks for two key files. The second asks for nothing and says to use your own computer. |

## What the page cannot check, and where it differs from the command-line client

The page says "not verified" next to anything it takes on the node's word. This
is the whole list as of round 6. The command-line client is `medivote/client/`.

What the page takes on the node's word:

- The election's status ("open", "closed" and so on) and its counts of ballots
  and voters, as far as they are only shown. Before it builds a ballot the page
  does not rely on the status: it compares the opening and closing times in the
  election's definition with the time of a block signed by the validators.
- That it was given the newest block. A node can answer from an older block
  that was signed correctly. The page then shows an older, true state.
- That every ring was handed over. A node can leave rings out. The voter is
  then told the key is not on the roll, and cannot vote through that node. The
  node cannot make the page sign over a ring the chain did not fix: each ring
  comes with a proof under a signed block, and the page checks it.
- The number of rings and their sizes in the overview. Each ring used is proved.
- The explanation of the count. The page compares its numbers with the result
  it has a proof for and shows the explanation only if they agree; the wording
  is the node's (or the file's).
- The answer to a cast ("accepted"). The receipt check in step 6 is the proof.

Where the page does less than the command-line client:

- The command-line client checks a whole block against its header (it works out
  the transaction root again and checks the hash of the previous commit). The
  page checks the header's signatures and a proof for the one entry it needs.
- The command-line client can be told a lowest block height to accept. The page
  cannot.
- The command-line client refuses an answer that is not in the one exact
  (canonical) form, or that has an entry it does not know. The page reads any
  well-formed answer and ignores extra entries.
- Before it casts, the command-line voter asks whether its key image is already
  recorded, and stops. The page does not ask first; the chain refuses a second
  ballot of the same key, and the page shows that refusal.
- The page reads a whole answer into memory before it checks its size (at most
  8 MB is accepted). The browser, not the page, is what stops a larger one.

Where the page does more:

- It refuses to do anything without the browser's cryptography and says why.
- It throws a prepared ballot away when the key, the election or the ranking
  changes, and it lets only one step run at a time.

## What no test and no line above can show

- That the files the node serves are the files that were reviewed. Whoever can
  change the files under `web/` on the node, or the node itself, controls what
  the page does with the voter's key. A voter can only trust the node they open
  the page from, or run the page from their own copy.
- What a browser extension, or other software on the voter's device, does.
