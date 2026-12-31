# Authentication security model

SIP digest authentication (RFC 3261, `qop=auth`) in `src/auth.zig`.

## What is protected

- **REGISTER and INVITE** must answer a 401 challenge. A user may register only
  their own address (403 otherwise).
- **Stored credentials** are HA1 hashes of `user:realm:password`; passwords are
  not kept after loading. A leaked table still lets its holder authenticate,
  since HA1 is all digest needs.
- **Replay:** a nonce is consumed by the first correct answer and expires after
  30s (`nonce_ttl_secs`). An expired nonce is answered with `stale=true`.
- **Flooding:** at most 1024 nonces are held (`max_nonces`); beyond that,
  arbitrary entries are evicted and their owners get a fresh 401.
- **User enumeration:** unknown user, wrong password and unknown nonce all get
  the same 401. Unauthenticated callers never reach the registrar lookup.
- **Timing:** the response digest is compared in constant time.

MD5 is used because SIP clients expect it.

## What is not protected

- **No transport security.** SIP and RTP are plain UDP, and the PBX listens on
  all interfaces. An observer can read everything and attack weak passwords
  offline. Run it only on a trusted network.
- **Built-in accounts.** `alice`, `bob` and `silent` with known passwords are
  always present unless a users file overrides their passwords.
- **In-dialog requests are identified by source address alone.** ACK, CANCEL
  and re-INVITE must come from the caller, BYE from the caller or callee. UDP
  source addresses can be spoofed.
- **Responses** are not checked for their source address.
- **Identity on calls:** the `From` header of an INVITE is not tied to the
  authenticated user.
- **MESSAGE and OPTIONS** are unauthenticated.
- **The digest `uri`** is not compared with the Request-URI.

## Credentials file

`user:password` lines, read from the path given on the command line or
`./users.conf`. Blank lines and `#` comments are skipped, malformed lines are
skipped with a warning. If the file cannot be read, only the built-in accounts
exist. Changes need a restart.
