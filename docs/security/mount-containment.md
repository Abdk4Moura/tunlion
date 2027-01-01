# Mount containment

A mount grants a peer access to one directory. "Inside this directory" must
hold on the filesystem, not only in the path string: a symlink inside the share
that points outside it must not carry a read or a mutation out of the share.

## The rule

Every operation resolves beneath the share root in the kernel, never by
comparing path strings. The code is in `crates/filament-peerloop/src/mount_proto.rs`.

- **Opens and truncate** go through `safe_open_beneath`. On Linux it uses
  `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`, so any component,
  including the last, that resolves outside the root fails with `EXDEV`. Other
  Unix systems walk the path one component at a time with
  `openat(O_DIRECTORY | O_NOFOLLOW)`, which refuses any symlink. Non-Unix
  platforms canonicalize and check the prefix: best effort, with no guarantee
  against a path that changes between the check and the use.
- **unlink, mkdir, rmdir and rename** act on a name and never follow the final
  component. They call `resolve_parent_beneath`, which resolves the parent to a
  directory handle guaranteed to be inside the root, then run the `*at` call on
  the bare final name. A final name of `.` or `..`, or an empty path (the root
  itself), is refused.

There is one containment decision per platform and five callers. A new mutating
handler must use one of these two helpers; none may call `std::fs` on a
resolved absolute path.

## Scope

- On Linux, in-share symlinks still resolve, so a mount behaves like the
  directory it shares.
- The read-only default is a separate gate: a write mount is the deliberate
  tier that exposes mutations at all.

History: the mutating handlers once resolved paths lexically and ran raw
`std::fs` calls, so a pre-existing symlink could move a mutation outside the
share. That was issue #148, fixed on 2026-08-07.
