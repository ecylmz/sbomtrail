# Field-level publication policy

This is a scientific data-minimization policy, not legal advice. It replaces the
earlier blanket omission of repository identities with field-level treatment.

## Published by default

- public repository identity and URL;
- GitHub node ID, canonical name, redirect status, default branch, and pinned
  public commit SHA;
- workflow and project-relative paths;
- generator match class, hashes, reason codes, completeness states, and derived
  classifications;
- source revision, request locator and parameters, API version, retrieval time,
  ETag, and response-body SHA-256;
- author-created normalized advisory and aggregate metadata.

## Withheld by default

- credentials and authorization headers;
- emails, profile payloads, or other personal fields unnecessary for the
  scientific decision;
- complete cached API bodies;
- copied workflow/source blobs or substantial source excerpts whose upstream
  licenses do not authorize redistribution.

Withheld source evidence is represented by an exact public commit permalink,
path, content hash, and deterministic re-fetch instruction. A documented
takedown/correction request can remove unnecessary personal data without
rewriting the scientific reason code or aggregate provenance.

## Authoritative platform basis

- [GitHub Terms: public repositories and lawful access](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service#8-public-repositories-and-lawful-access)
- [GitHub Acceptable Use Policies](https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies)
- [GitHub Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement)
- [Licensing a repository](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository)
- [Permanent links to files](https://docs.github.com/en/repositories/working-with-files/using-files/getting-permanent-links-to-files)

The platform terms permit lawful access to public repository content but do not
grant a blanket license to republish every payload. This package therefore
publishes factual identifiers and derived metadata while using permalinks and
hashes instead of redistributing source blobs.
