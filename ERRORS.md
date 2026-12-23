# Error codes of did-btcr2-rust

These are the error codes this implementation raises that neither the did:btcr2 specification, DID Resolution nor
VC Data Integrity defines. A problem details `type` of the form
`https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#<code>` points here, where `<code>` is the lowercase
code name, the anchor of its heading below. The `detail` member names the specific limit or beacon.

Every other code carries the type URL of the specification that defines it: `https://btcr2.dev/ns#<CODE>` for the
did:btcr2 errors, `https://www.w3.org/ns/did#<CODE>` for DID Resolution's and `https://w3id.org/security#<CODE>` for
VC Data Integrity's. A code below moves to its specification's namespace if the specification adopts it.

## RESOURCE_LIMIT_EXCEEDED

- Type: `https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#resource_limit_exceeded`
- Title: Resource limit exceeded
- HTTP status in the DID Resolution HTTP(S) binding: 503
- Refines: nothing

A limit of this implementation was reached. It is never a statement that the DID is invalid. Raised when:

- a contemporary DID document declares more beacons than the resolver processes;
- an update or CAS Announcement fetched from a content source is larger than the resolver reads;
- a create or an update would produce a DID or an update that this implementation's resolver refuses (too many
  beacons), so it is not built;
- the client's per-resolve request budget is spent;
- content passes the per-object bound, either this resolver's or the one the content source reports;
- the content fetched for one resolve passes the per-resolve content cap.

A limit error code is proposed to the did:btcr2 specification in its issue on beacon-count limits,
[dcdpr/did-btcr2#434](https://github.com/dcdpr/did-btcr2/issues/434).

## UNSUPPORTED_BEACON

- Type: `https://github.com/dcdpr/did-btcr2-rust/blob/main/ERRORS.md#unsupported_beacon`
- Title: The DID document declares a beacon this resolver does not resolve
- HTTP status in the DID Resolution HTTP(S) binding: 500
- Refines: nothing

Raised when a DID document declares one Beacon Address under two beacon types: the specification does not say which
type reads that address's signals. The code is expected to be withdrawn once the did:btcr2 specification decides that
case.
