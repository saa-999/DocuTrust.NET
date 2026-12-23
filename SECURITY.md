# Security policy

## Supported versions

Fixes go into the latest version on [NuGet](https://www.nuget.org/packages/DocuTrust.NET/). Older versions do not get their own updates.

## Report a vulnerability

Please do not open a public issue, a pull request or a discussion for a vulnerability.

- Use **Report a vulnerability** on the [Security tab](https://github.com/saa-999/DocuTrust.NET/security) of the repository, if the button is there.
- Otherwise write to the maintainer. The address is at the end of the [README](README.md).

It helps to include:

- the version of DocuTrust.NET and of .NET
- what you expected and what happened instead
- a file that shows the problem, or the code that creates it. Put a file with a real threat in an archive with a password.

This is a project of one person and development is paused for now, so an answer can take a while.

## What counts as a vulnerability

- A file with active content that is reported as clean, when [What the scan refuses](README.md#what-the-scan-refuses) lists that content
- A wrong file type or a deceptive file name that passes validation
- A file that makes a scan use much more memory or time than its limits allow, or that crashes the process
- A message or exception that reveals a path, a file name or content

The points under [Limitations](README.md#limitations) are known. A harmless file that is refused is a normal bug, so an issue is fine for it.

## Past findings

[SECURITY_FINDINGS.md](SECURITY_FINDINGS.md) lists every weakness found so far, with its fix and the test that guards it.
