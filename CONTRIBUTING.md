# Contributing to Beskar.Tokens

Thank you for your interest in improving `Beskar.Tokens` and `Beskar.Permissions`! We welcome community contributions to help make these libraries more robust, secure, and fast.

## Our Approach to Contributions

While we appreciate Pull Requests (PRs), please note the following policy:

1. **Right of Refusal:** The maintainer reserves the right to accept, modify, or reject any contribution for any reason.
2. **Design Alignment:** Contributions must align with the architectural goals, security posture, and coding standards of the repository.
3. **Ownership:** By submitting a Pull Request, you agree that the maintainer may modify your code and that the final implementation is subject to the maintainer's discretion.

## How to Contribute

### 1. Reporting Bugs
If you find a bug, please open an issue describing the problem, including:
* Your environment (OS, .NET version).
* Steps to reproduce the issue.
* Expected vs. actual behavior.

### 2. Feature Requests
Please open an issue to discuss new features before starting any work.

### 3. Submitting Pull Requests
To submit a change:
1. Fork the repository.
2. Create a feature branch (`git checkout -b feature/YourFeature`).
3. Ensure your code follows `CodeStyle.md`.
4. Add or update deterministic `TUnit` tests as necessary.
5. Submit your PR with a clear description of the changes.

## Coding Standards

* **Language:** Use C# as the primary programming language.
* **Style:** Follow `CodeStyle.md` (strictly one type per file, PascalCase, file-scoped namespaces, C# 14 `extension(...)` blocks).
* **Indentation:** Use **3 spaces** for indentation instead of 4 or tabs.
* **Comments:** Provide sharp XML documentation comments for public members in English.
* **Clean Code:** Keep hot paths span-first, zero-reflection, and NativeAOT-ready.
