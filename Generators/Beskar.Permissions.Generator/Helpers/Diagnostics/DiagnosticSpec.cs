using Beskar.Permissions.Generator.Helpers.Memory;

namespace Beskar.Permissions.Generator.Helpers.Diagnostics;

internal readonly record struct DiagnosticSpec(
   string DiagnosticId,
   SequenceArray<string> Arguments,
   LocationSpec? Location = null,
   string? DeduplicationKey = null);
