# dpm-audit-tool

The audit tool reports which audit reports apply to a DAR, and which of them
are valid. The reports come from the
[identity repository](https://github.com/daml-community/dpm-identity), which
holds the auditors' identities and the signed reports they write. The format of
the reports is specified in
[dpm-audit-format](https://github.com/daml-community/dpm-audit-format).

The tool's program is called `dpm-registry-audit`, and its error messages start
with that name.

## Requirements

- [`nix`](https://nixos.org/download/) installed. The commands below enable
  flakes for the one command, so they don't need to be enabled in your nix
  configuration. Nix provides everything else the tool runs: `dpm`, `git` and
  `gpg`.

`--accept-flake-config` accepts the settings in the tool's `flake.nix`,
including its binary cache, so nix can download the tool instead of building
it. Nix only uses that cache if your user is trusted (`trusted-users` in
`nix.conf`); otherwise it builds the tool from source, which takes longer.

On its first run, the tool runs `dpm bootstrap`, which installs `dpm` into
`~/.dpm`, or into `$DPM_HOME` if that is set, and prints
`Bootstrapping dpm …` to stderr. Later runs reuse it.

## Usage

```sh
nix --extra-experimental-features 'nix-command flakes' run --accept-flake-config \
  github:daml-community/dpm-audit-tool -- DAR IDENTITY_REPOSITORY
```

Both arguments are required and positional.

- `DAR`: the path of the DAR file to look up.
- `IDENTITY_REPOSITORY`: the path of a checkout of the
  [identity repository](https://github.com/daml-community/dpm-identity).

## What it does

1. Runs `dpm damlc inspect-dar --json DAR` to read the name, version and
   package id of the DAR's main package, and takes the SHA-256 of the file as
   the DAR's digest.
2. Runs `git rev-parse HEAD` in `IDENTITY_REPOSITORY`, and reports that commit
   as the version of the repository it read. The tool reads the files on
   disk, so when files under `identities/` or `audits/` differ from that
   commit, including untracked files, it says that the checkout has
   uncommitted changes.
3. Reads `identities/` and `audits/dars/` from the checkout, verifying every
   report and revocation against the key its report names, with `gpg` and
   `gpgv` in a temporary home directory so that the keyring of the user is
   never consulted.
4. Selects the reports whose `dar-hash` is the SHA-256 of the DAR.
5. Classifies each report as valid, revoked, by an auditor whose identity is
   revoked, or signed after its key expired, and prints them. A `revoke.json`
   in any key directory of an identity revokes the whole identity: every
   report of that auditor is invalid, whenever it was signed. A report signed
   before its key expired stays valid: the tool takes the time of the
   signature from the signature, which the signer sets.

The tool doesn't verify the identity repository's
[gittuf](https://gittuf.dev) policy. It reads the checkout as it is, and
trusts that it holds the history of the identity repository.

## Exit codes

| Code | Meaning                                                              |
| ---- | -------------------------------------------------------------------- |
| 0    | The DAR has a valid report that passed, and none that failed.        |
| 1    | The command failed, and the reason is on stderr.                     |
| 2    | The DAR has no reports.                                              |
| 4    | The DAR has a valid report that failed, or none that passed.         |

A DAR can have reports from more than one auditor. One valid report whose
decision is `failed` is enough for exit code 4, also when a valid report from
another auditor passed. A report that isn't valid, for example because it
was revoked, doesn't count either way. An auditor that audits the same DAR
again revokes its earlier report, so that only the new decision counts.

## Output

```
identity repository at 7c0f1ae6a1d1cbb6bd1d6ec3cbba41fbf5fd7d61

  top 1.0.0
    top-1.0.0-1111111111111111111111111111111111111111111111111111111111111111
    passed  alice  2026-09-20
      No critical or high severity findings.
```

The first line is the commit of the checkout, followed by ", with uncommitted
changes" when the checkout has them. Then comes the main package of
the DAR, its qualified package id, and one entry per valid report: the
decision, the auditor's identity, the date of the assessment, and the
auditor's message wrapped underneath.

Any audits of the DAR that were ignored are listed below, each with the
reason it was ignored:

```
identity repository at 7c0f1ae6a1d1cbb6bd1d6ec3cbba41fbf5fd7d61

  top 1.0.0
    top-1.0.0-1111111111111111111111111111111111111111111111111111111111111111
    no valid audit

!! 1 audit is not valid and was ignored
  top 1.0.0
    top-1.0.0-1111111111111111111111111111111111111111111111111111111111111111
    revoked  alice  2026-09-20
      the auditor revoked the report: the audit covered the wrong commit
```

## Example

The script below checks the audits of `data-default.dar`, downloaded from the
[DPM registry](https://oci.canton.obsidian.systems/home), against the latest
commit of the identity repository, in a temporary directory. It again requires
`nix`:

```sh
#!/usr/bin/env bash
set -euo pipefail

workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
cd "$workdir"

# The DAR to check.
curl -fsSL -o data-default.dar \
  https://oci.canton.obsidian.systems/v2/dars/obsidian-systems/data-default/blobs/sha256:2b6c9c8fc515450bdae1ea878e95cc7ca46ec787f97140cce4130e36b2925f08

# The identity repository, at its latest commit. It has to be a checkout and
# not an archive of one: the tool reads the commit the checkout is at.
git clone --quiet https://github.com/daml-community/dpm-identity.git

# The tool exits with a non-zero code when the DAR has a valid report that
# failed or none that passed, so the script keeps the code instead of
# stopping on it.
status=0
nix --extra-experimental-features 'nix-command flakes' run --accept-flake-config \
  github:daml-community/dpm-audit-tool -- data-default.dar dpm-identity \
  || status=$?
printf 'exit code: %s\n' "$status"
```

As of
[`7c8583df6d723c7aba8594cfb62b166f0d0d265a`](https://github.com/daml-community/dpm-identity/commit/7c8583df6d723c7aba8594cfb62b166f0d0d265a),
`halborn` has audited this DAR and decided that it passed, so the script
prints:

```
identity repository at 7c8583df6d723c7aba8594cfb62b166f0d0d265a

  data-default 0.0.1
    data-default-0.0.1-9c9ad25652d1879913bb83e60cd9aa70077703b32d93b8cb028ed6544a4ef4df
    passed  halborn  2026-11-30
      No security findings were identified during the audit. Overall: 0
      findings (0 Critical, 0 High, 0 Medium, 0 Low, 0 Informational);
      unresolved Critical/High: 0, unresolved Medium: 0.
exit code: 0
```

The first run takes a while, since nix builds the tool; later runs start at
once.

## License

Copyright 2026 Obsidian Systems

Licensed under the [Apache License, Version 2.0](LICENSE).
