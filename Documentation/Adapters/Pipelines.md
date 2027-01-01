# Beskar.Pipelines Adapter (`Beskar.Tokens.Pipelines`)

`Beskar.Tokens.Pipelines` bridges `Beskar.Tokens` and `Beskar.Permissions` into `Beskar.Pipelines` command/query execution, HTTP endpoints, and `Beskar.Pipelines.Mqtt` cluster revocation.

## Dependency Injection Setup

```csharp
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Pipelines.DependencyInjection;

builder.Services
   .AddBeskarPipelines()
   .UseTokenRevocationStore(mqttRevocationSync)
   .AddGeneratedPipelineHandlers();

builder.Services.AddBeskarTokensPipelinesBridge(new CompositePipelineTokenOptions
{
   DefaultIssueFormat = TokenFormat.PasetoV4Local,
   JwtValidation = new JwtValidationOptions
   {
      AllowedAlgorithms = [JwtAlgorithm.HS256]
   }
});
```

## Components

### `CompositePipelineTokenAuthenticator`
Implements `Beskar.Pipelines.Contracts.Interfaces.ITokenAuthenticator`, allowing `[Authorize]` pipeline requests to authenticate transparently using:
- PASETO `v4.local` / `v3.local` / `v4.public` / `v3.public`
- JWT (`HS*`/`ES*`/`RS*`/`PS*`/`EdDSA`/`ML-DSA`)
- Prefixed API keys (`bsk_live_...`)

`DefaultIssueFormat` is validated fail-fast at construction so non-issuable formats fail immediately rather than at runtime.

### `PipelinesRevocationBridge`
Adapts `Beskar.Pipelines.Contracts.Interfaces.ITokenRevocationStore` (such as `MqttTokenRevocationSync`) to `Beskar.Tokens.Contracts.Interfaces.ITokenRevocationProvider`:
- `RevokeAndBroadcastAsync(tokenId, expiresAtUtc)` revokes locally and broadcasts an HMAC-authenticated MQTT v5.0 revocation message across all cluster nodes.
- `IsRevoked(ReadOnlySpan<char> tokenId)` executes against the local in-memory revocation table on the hot path.

### `PipelinePermissionBridge`
Provides C# 14 extension methods on `PermissionPolicyEngine<TMask>` and `IScopedPermissionEvaluator<TMask>` accepting a `PipelinePrincipal` directly so custom `[PipelineStage]` filters can run O(1) bitmask checks, explicit denies, scope attenuation, project/group overrides, and step-up MFA elevation across both HTTP and in-memory transports.

- **Strict API-key capability ceilings**: `ToPermissionContext` never elevates API-key principals (including bitmask-only `prm:` keys and zero-scope keys) with ambient `directGrants`, and always strips API-key MFA claims.
- **Malformed tenant rejection**: non-empty `TenantId` values containing whitespace-only text, control characters, unpaired UTF-16 surrogates, or >128 characters fail closed across `ToPermissionContext`, `Evaluate`, and `EvaluateAsync`.

```csharp
var decision = await evaluator.EvaluateAsync(
   context.Principal,
   request.RequiredPermissions,
   scopeHierarchy: request.ScopeHierarchy,
   targetTenantId: request.TargetTenantId,
   resource: context.RequestName,
   action: context.Transport.TransportName,
   ct: ct);
```

See [Examples/Beskar.Tokens.Pipelines.Example](../../Examples/Beskar.Tokens.Pipelines.Example) for a complete two-node cluster running declarative `[HttpEndpoint]` handlers, `[Idempotent]` replay, `PipelinePermissionStage`, `InMemoryTransportContext`, and MQTT v5.0 revocation.
