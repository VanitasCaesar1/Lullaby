# Security policy

Lullaby signs people in to other people's apps, so a flaw in it is a flaw in every app that trusts it. Thank you for
reporting one privately.

## Reporting a vulnerability

Report it privately on GitHub: [open a private vulnerability report](https://github.com/VanitasCaesar1/lullaby/security/advisories/new).
Please do not open a public issue, discussion or pull request for it.

Include what you can of:

- what an attacker can do, and what they need first (an account, a client, network position);
- the version (`GET /version`) or commit, and the relevant configuration with secrets removed;
- steps or a proof of concept, against your own deployment.

You will get an answer within 5 working days. We agree a disclosure date with you, fix the problem, publish an advisory
on the repository and credit you unless you ask us not to.

## Scope

In scope: the `lullaby` server and its hosted sign-in, account and console pages, the database migrations,
`@lullaby/auth-client`, the `Dockerfile` and the example stack in `deploy/`.

Examples of what we want to hear about: signing in as someone else, bypassing a second factor or step-up, token or
session forgery, redirect URI or `state` handling that leaks a code, SAML signature or replay problems, cross-tenant
access between organizations, SCIM or management API access beyond a key's scopes, secrets readable at rest, and
injection of any kind.

Out of scope: problems that need a deployment's operator to configure it against the documented checks (the server
refuses to start on a public interface with an unsafe configuration), denial of service by volume, missing security
headers with no shown impact, and reports from automated scanners without a working case.

Test only against a deployment you run. Never against someone else's.

## Supported versions

Before 1.0, only the latest release receives security fixes. From 1.0, the latest minor release of the current major
version does, and the changelog's Behaviour section carries an advisory for each fix.
