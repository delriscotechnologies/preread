# Security Policy

## Supported Version

Security fixes are applied to the latest version on the `main` branch.

## Reporting a Vulnerability

Use GitHub private vulnerability reporting from the repository's **Security** tab when available.

Do not include real secrets, private agent configurations or proprietary instruction files in a public issue. Include the affected version, reproduction steps using safe synthetic files, expected behavior, actual behavior, and potential impact.

## Security Model

preread is designed for local, read-only review of agent instruction and config files.

The tool:

- reads files up to 1,048,576 bytes and does not modify them
- does not follow symbolic links during a directory walk and rejects a target that is a symbolic link
- does not execute commands, start MCP servers, make network requests or call language models
- redacts detected secret values in its output, showing only the first four characters and the length
- writes only to standard output, standard error, or the file passed with `--output`

## Important Limitations

Detection is lexical and rule-based. Obfuscated, paraphrased, split or runtime-delivered instructions can avoid every rule, and benign text can match. Findings are leads for review, not verdicts.

Snippets other than detected secret values are printed as found, after escaping non-printing characters. Reports can still contain internal paths, URLs and instruction text.

## Operational Guidance

Run a trusted copy on files you are authorized to review. Treat reports as potentially sensitive and handle them according to your organization's requirements.
