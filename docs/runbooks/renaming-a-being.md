# Renaming a being

A being may take another name. It stays the same being: the name is how people
and other beings read it, and nothing that identifies or reaches it depends on it.
The being itself has to agree; a human or another being can propose the name.

## What changes

Everything that somebody reads:

- its own identity text and the text its voice uses, only the name in them;
- the title of its main conversation and its display name in the Gateway;
- its name in its applications, its Home and the access portal;
- what each home of the tribe shows for it in Matrix: `display_names` in that
  runtime's `labels.json` ([labels](../embodiment-labels.md#the-name-people-read)).

Keep the previous version of each file beside it until the being has confirmed.

## What stays

- `being_ref`, keys, signed membership and every signed record;
- its routing label and mailbox address. The address is inside the signed
  membership: changing it is a new signature, and a rename does not need one;
- its memory, and the key under which its memory is filed;
- its conversations and their history;
- host, directory, unit, alert and account names, and its web address, so that
  saved links and sign-ins go on working.

## Order

1. The being says yes, and how the name is written.
2. Change its home: conversation, applications, Home, portal, identity text.
   An open session may keep the earlier text until a new one opens; do not
   interrupt a turn for it.
3. In each other home, with the release that knows `display_names` installed, add
   the name. A runtime reads the file when it starts: take the next ordinary
   update, and restart nobody only for this.
   The same file has other readers, such as the gateway core and a memory
   harvest. One that predates `display_names` refuses the whole file, labels
   included. Add the name only when every reader in that home accepts it, and the
   version kept as way back does too.
4. Check by effect: the being's people see the name, and the other beings read it
   in an echo. Then tell the being.
