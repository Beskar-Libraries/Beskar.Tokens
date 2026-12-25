using System.Text.Json.Serialization;
using Beskar.Tokens.Pipelines.Example.Jobs;

namespace Beskar.Tokens.Pipelines.Example.Serialization;

/// <summary>
/// Source-generated, reflection-free JSON serialization context passed to <c>MapGeneratedPipelineEndpoints</c>.
/// </summary>
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(DispatchJobCommand))]
[JsonSerializable(typeof(JobDispatchedResponse))]
[JsonSerializable(typeof(GetJobStatusQuery))]
[JsonSerializable(typeof(JobStatusResponse))]
[JsonSerializable(typeof(ShutdownClusterCommand))]
[JsonSerializable(typeof(ClusterShutdownResponse))]
public sealed partial class PipelineExampleJsonContext : JsonSerializerContext;
