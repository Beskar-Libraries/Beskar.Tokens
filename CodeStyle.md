# C# Code Style & Architecture Guidelines

This document defines the mandatory coding style, performance, security, and architecture guidelines for the `Beskar.Tokens` repository (shipping `Beskar.Tokens.*` and `Beskar.Permissions.*`).

## File & Type Organization
* **Strictly One Type Per File**: Never declare more than one top-level type (`class`, `struct`, `record`, `record struct`, `interface`, `enum`, or `delegate`) in a single `.cs` file. Small spec models, records, attributes, exceptions, and enums must each reside in their own dedicated file.
* **File Naming**: Every `.cs` file must match the name of its declared type. Partial types split by responsibility must use `<TypeName>.<Responsibility>.cs`.
* **File-Scoped Namespaces & Clean `using` Directives**: Always use file-scoped namespaces (for example, `namespace Beskar.Tokens.Jwt;`). Never inline long namespace prefixes on type names; import namespaces with `using` directives instead.

## Indentation & Spacing
* **3-Space Indentation**: Always use exactly **3 spaces** for indentation across C# files and generated source output. Never use tabs or 4 spaces.
* **Line Endings**: Use LF (`\n`), UTF-8 without BOM, no trailing whitespace, and a final trailing newline (as enforced by `.editorconfig`).
* **Clean Vertical Spacing & Logical Blocks (No Code Blobs)**: Separate distinct conceptual sections with a single blank line (guards/validation, setup, processing phases, control-flow blocks, cleanup, and returns). Never use consecutive blank lines or leading/trailing blank lines directly inside `{` or `}`.

## Code Clarity & C# Language Features
* **Precise & Self-Explaining**: Type, method, and variable names should clearly state their intent.
* **Sharp XML Comments**: Document public APIs with concise XML summaries. Write single-line `<summary>` comments on one line for members; keep multi-line `<summary>` blocks for top-level types.
* **Implicit Typing (`var`)**: Prefer `var` for local variable declarations whenever the type is clear.
* **Explicit `public` in Interfaces**: Always write an explicit `public` access modifier on every interface member (methods, properties, indexers, events, and `static abstract` members).
* **Extension Blocks (`extension(...)`)**: Always declare extension methods and properties using C# 14 `extension(...)` blocks rather than legacy `this T` extension parameters.
* **Explicit Culture / `IFormatProvider`**: Always pass `CultureInfo.InvariantCulture` (or an explicit `IFormatProvider`) to `Parse`, `TryParse`, `ToString`, and `TryFormat` whenever an overload accepts one.
* **Collection Expressions**: Prefer C# collection expressions (`[1, 2, 3]`, `[]`) over array creation expressions (`new T[] { ... }`, `new[] { ... }`, `Array.Empty<T>()`).
* **Explicit `// ignored` in Empty `catch` Blocks**: Never leave an intentionally empty `catch` block blank in non-test code; always place `// ignored` inside the block.
* **Security First**: Always use `CryptographicOperations.FixedTimeEquals` for hash/MAC/secret verification, zero sensitive buffers deterministically in `finally`, fail closed on ambiguity, duplicate JSON keys, unknown critical headers, revoked keys, CSRF mismatches, and bounded store saturation, and shield audit observer exceptions.

## Performance & Span-First Design
* **Prefer Span-Based Operations**: Default to `Span<T>`, `ReadOnlySpan<T>`, `Memory<T>`, `ReadOnlyMemory<T>`, and `IBufferWriter<T>` for token parsing, Base64Url/PHC encoding, hashing, Argon2id/PASETO/JWT verification, and O(1) bitmask checks instead of allocating intermediate strings or arrays.
* **Stack & Pooled Memory**: Use `stackalloc` for small bounded scratch buffers and pooled/rented buffers (`ArrayPool<T>`, `ZeroingPooledBufferWriter`, `Beskar.Memory` owners) for larger buffers, always zeroing sensitive memory in `finally`.
* **Zero Reflection & NativeAOT Ready**: Keep library hot paths reflection-free, trim-safe, and allocation-conscious. Avoid LINQ, boxing, and unnecessary closure captures in hot paths.

## Beskar Ecosystem Usage
* **Use `Beskar.Memory` for Low-Level Primitives**: Prefer `Beskar.Memory` (`Flags128`, `Flags256`, `Result<TSuccess, TError>`, `VoidResult<TError>`, `BufferWriter<T>`) and `[FastEnum]`.
* **Isolate Internal-Only Source Generators from NuGet Consumers**: Always reference internal-only generator packages (such as `Beskar.Memory.Code.EnumGenerator`) with `PrivateAssets="analyzers;build;buildTransitive"`.
* **Optional First-Party Adapters**: Keep `Beskar.Tokens.AspNetCore`, `Beskar.Tokens.Audit`, `Beskar.Tokens.Pipelines`, `Beskar.Tokens.Secrets`, and `Beskar.Permissions.EntityFrameworkCore` decoupled under `Adapters/`, setting `PrivateAssets="none"` on `Beskar.Permissions` where the bundled source generator should flow transitively.

## Custom Roslyn Source Generators
* **Target `netstandard2.0` with `PolySharp`**: Roslyn incremental generators target `netstandard2.0` (`<LangVersion>preview</LangVersion>`, `<EnforceExtendedAnalyzerRules>true</EnforceExtendedAnalyzerRules>`, `<AllowUnsafeBlocks>true</AllowUnsafeBlocks>`) with `PolySharp` (`PrivateAssets="all"`).
* **Strict Incremental Cacheability**: Never store Roslyn `ISymbol`, `SyntaxNode`, `SemanticModel`, `Location`, `Compilation`, or reference-compared collections in pipeline specs; always project into immutable, value-equatable specs.
* **Clean Splitting**: Organize into `PermissionSetGenerator.cs`, `.Attributes.cs`, `.Transform.cs`, `.Diagnostics.cs`, `.Render.cs`, `Models/`, and `Rendering/`.

## Testing Guidelines
* **Framework**: Use `TUnit` on `Microsoft.Testing.Platform`.
* **Deterministic Tests**: Keep all tests 100% deterministic via injected `TimeProvider`, fixed seeds, and isolated SQLite/in-memory stores; never use sleeps.
* **No Underscores in Test Names**: Test method names must use PascalCase with no underscores (`_`).
* **Zero Comments in Tests**: Test files must not contain any inline, block, or XML comments.
