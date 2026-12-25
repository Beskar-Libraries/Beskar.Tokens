using Beskar.Permissions.Generator.Helpers.Memory;

namespace Beskar.Permissions.Generator.Helpers.Diagnostics;

internal readonly record struct MaybeSpec<T>(
   bool HasValue,
   T Value,
   SequenceArray<DiagnosticSpec> Diagnostics);
