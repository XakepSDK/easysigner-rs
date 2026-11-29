# My documents

Status: agreed 2026-11-29. A list of every document the owner signed, kept on the device,
each as its newest copy: with everyone's signatures once a later copy reaches the app.

## What is kept

- **Whose:** a document with a signature made by one of the keys saved in the app (a company
  key counts too). Signed in the app or arrived later, it doesn't matter.
- **When:** right after signing; on the lawyer's phone, when a meeting starts, after each
  accepted signer, and when it finishes; on a signer's phone, when the lawyer accepts the
  signature and when the final copy is fetched; and whenever a file is opened or checked in
  the app.
- **One copy per document, the newest.** A file is a newer copy of a kept one when it holds
  every signature the kept one has, and more. Signatures are told apart by their signature
  value (its SHA-256), so this works the same for PDF, .cms and XML. A file holding fewer, or
  the same, changes nothing. Two copies that each have signatures the other lacks (two people
  co-signing the same .cms apart) stay as two rows.
- **In person,** the meeting's id (`doc_id` in docs/in-person-signing.md) ties the copies of
  one meeting together: the signer's row exists from Accept on, before it has a file, and the
  final copy fills it.
- **Older documents:** the app kept no signed files before this, so the list starts empty;
  opening an old signed file adds it.

## Status of a row

| Status | When |
|---|---|
| Signed | Signed outside a meeting. The row lists who signed; the app can't know who else is expected. |
| Signing in person | The lawyer's meeting is open. |
| Waiting for the final copy | A signer was accepted; the final PDF hasn't been fetched yet. |
| Everyone signed | The meeting finished (lawyer), or its final copy was fetched (signer). |

## Screens

- Home: **My documents**, with how many.
- The list: newest first, each row the file's name, when the owner signed, who signed, and the
  status. A row opens the usual check (Who signed), with Open, Send and Remove.
- A row waiting for the final copy has no file yet: it says to scan the lawyer's QR code
  again once everyone has signed, with a button to do so.

## Storage

The app's private folder (`files/documents/` on the phone, the app data folder on a
computer): for each document, `ID.doc` (the file) and `ID.meta` (a few lines of text: the
name, the status, the meeting's id, the signature hashes and the signers, so the list opens
without checking every file). No encryption of our own (the KNB EDS-only exemption, see
notes/decentralized-sync.md). Each file is written to a temporary name first, then renamed.

## The desktop window

The same store, in the data folder next to the keys (`documents/`). Home has a third choice,
My documents; a row opens on the Check screen, with Save a copy and Remove from My documents
(no Add my signature: it is signed already). A file signed, opened or checked in the window
is kept the same way as on the phone. The window doesn't sign in person, so its rows are
Signed (or Everyone signed for a final copy opened there).

## Later

- Export all (moving to a new phone).
- Automatic delivery of later signatures (decentralized-sync.md).
