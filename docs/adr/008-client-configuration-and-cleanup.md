# ADR 008: Managed SSH Include and exact relay cleanup

Status: accepted

## Context

SSH aliases should work with ordinary OpenSSH, SFTP and Git without hand-written ProxyCommand entries. Existing
personal config must survive adding, updating and removing profiles. Relay cleanup must distinguish our Worker
from unrelated account resources and retain usable local state when deletion fails.

## Decision

Store ordered profile metadata and rendered Host sections in `<config>.flareway`. Prepend one owned Include to the
chosen config, ending the included file with `Host *` to restore the global scope for original directives. Validate
the generated file against its metadata before editing; preserve all original config text as opaque UTF-8 bytes.
Reject symlink files, ambiguous Include expansions and modifications to owned content. The default path is
`~/.ssh/config`; custom config and executable paths support isolated tests and portable installations.

Render commands from arguments using an explicit POSIX/Windows grammar. Escape literal percent signs for the
directives that expand tokens. Include paths reject percent signs because installed OpenSSH 9.5 does not expand
them, while current OpenSSH documentation allows expansion. This is an explicit input restriction, rather than
silently producing a missing Include. Identity and executable paths retain literal percents and spaces.

Hold an OS lock on a separate persistent file. Write a private, synced temporary file in the target directory and
atomically replace each config file. Add writes the Include target first; final removal removes its reference first.
There is no atomic two-file transaction, so repeats recover an interrupted operation. Unix files use mode `0600`;
Windows removes inherited grants on newly created files and grants the current user, SYSTEM and Administrators full
access (via native Win32 security APIs as of R12, replacing the initial `whoami`/`icacls` subprocesses). Platform queries stay outside profile rendering.

Cleanup requires an exact validated Worker name and the same local lock as `serve`. Inspect Cloudflare's script
list and require the `flareway` tag for that exact name. Absence is a valid terminal result. Delete without `force`,
then remove the name's saved credentials; a remote refusal preserves them. Keep lock files to prevent two owners
locking different inodes after unlink. SSH alias removal remains a separate operation on the client machine.

## Consequences

Existing defaults follow specific managed hosts, and unrelated host definitions retain their original text. Managed
files are regenerated deterministically; users edit options through `ssh add`, not directly in the generated file.
Atomic replacement does not preserve arbitrary original ACLs or file metadata: config files receive private grants.
Directories are not separately synced for power-loss durability. External editors and external account mutations
do not share our locks; concurrent such changes remain outside the ownership contract.

Account arguments share one validated loader. `--api-token-file` reads a plain token with optional final CR/LF;
it conflicts with argv/environment token sources. The token never appears in profile metadata or diagnostics.

[ADR 009](009-optional-authentication.md) adds optional SSH relay secrets. Profiles retain only the canonical
secret-file path and render it into the proxy command with the same argument and percent escaping rules.

## References

- [OpenSSH configuration, Include, ProxyCommand and tokens](https://man.openbsd.org/ssh_config)
- [Win32 SetNamedSecurityInfoW and SDDL](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setnamedsecurityinfow)
- [Cloudflare list scripts](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/methods/list/)
- [Cloudflare delete Worker](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/methods/delete/)
