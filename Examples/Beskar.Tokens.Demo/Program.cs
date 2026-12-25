using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Audit.Integrity;
using Beskar.Audit.Sinks.DependencyInjection;
using Beskar.Audit.Sinks.Memory;
using Beskar.Mqtt.Client;
using Beskar.Mqtt.Common.Builders.Connecting;
using Beskar.Mqtt.Common.Builders.Disconnecting;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Mqtt.Server;
using Beskar.Networking.Transports.Memory;
using Beskar.Networking.Transports.Memory.Extensions;
using Beskar.Permissions;
using Beskar.Permissions.Contracts.Enums;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.DependencyInjection;
using Beskar.Pipelines.Contracts.Models;
using Beskar.Pipelines.Mqtt.Options;
using Beskar.Pipelines.Mqtt.Revocation;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Keys;
using Beskar.Tokens.ActionTokens;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.Audit.DependencyInjection;
using Beskar.Tokens.Audit.Options;
using Beskar.Tokens.Audit.Sinks;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Interfaces;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.DependencyInjection;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Mfa;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Passwords;
using Beskar.Tokens.Pipelines;
using Beskar.Tokens.Secrets;
using Beskar.Tokens.Stores;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Tokens.Demo;

/// <summary>
/// End-to-end demonstration of <c>Beskar.Tokens</c>, <c>Beskar.Permissions</c>, <c>Beskar.Secrets</c>,
/// <c>Beskar.Pipelines.Mqtt</c>, and <c>Beskar.Audit</c> working together.
/// </summary>
public static class Program
{
   /// <summary>Runs the demonstration suite.</summary>
   public static async Task Main()
   {
      Console.WriteLine("=== Beskar.Tokens + Beskar.Permissions Enterprise Showcase ===");
      Console.WriteLine();

      var services = new ServiceCollection();
      services.AddBeskarAudit(o => o.HashChainMode = AuditHashChainMode.InRecorder)
         .AddInMemorySink();
      services.AddBeskarTokensAudit(new TokenAuditOptions
      {
         AuditSuccessfulValidations = true,
         AuditAllowedPermissions = true
      });
      services.AddBeskarPermissionSet<PlatformPermissionMask, PlatformPermissionCatalog>(auditAllowedChecks: true);

      await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
      {
         ValidateScopes = true,
         ValidateOnBuild = true
      });

      var auditSink = provider.GetRequiredService<BeskarTokensAuditSink>();
      var memoryAuditSink = provider.GetRequiredService<InMemoryAuditSink>();
      var permEngine = provider.GetRequiredService<PermissionPolicyEngine<PlatformPermissionMask>>();
      var roleStore = provider.GetRequiredService<IRolePermissionStore<PlatformPermissionMask>>();

      RunPermissionsDemo(permEngine, roleStore);

      using var secretsKeyRing = new InMemoryKeyRing();
      secretsKeyRing.CreateKey("auth-sym", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);
      secretsKeyRing.CreateKey("auth-pepper", CipherAlgorithm.Aes256Gcm, KeyPurpose.SymmetricSigning);

      using var secretsAsymRing = new AsymmetricSigningKeyRing();
      secretsAsymRing.CreateKey("auth-ec", SigningAlgorithm.EcdsaP384Sha384);

      var symProvider = new SecretsSymmetricTokenKeyProvider(secretsKeyRing, "auth-sym", KeyPurpose.SymmetricSigning);
      var asymProvider = new SecretsAsymmetricTokenKeyProvider(secretsAsymRing, "auth-ec");
      var pepperProvider = new SecretsPasswordPepperProvider(secretsKeyRing, "auth-pepper", KeyPurpose.SymmetricSigning);

      var endPoint = new MemoryEndPoint($"beskar-tokens-demo-{Guid.NewGuid():N}");
      var broker = MqttServerFactory.CreateBuilder()
         .UseMemory(endPoint)
         .WithDefaultClientIdGenerator()
         .Build();

      await broker.StartAsync();

      var clientA = MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));
      var clientB = MqttClientFactory.Create(new MemoryNetworkClient(new MemoryTransportOptions()));

      await clientA.ConnectAsync(new ConnectOptionsBuilder(endPoint).WithClientId("auth-node-a").WithProtocolVersion(MqttProtocolVersion.V50).Build());
      await clientB.ConnectAsync(new ConnectOptionsBuilder(endPoint).WithClientId("auth-node-b").WithProtocolVersion(MqttProtocolVersion.V50).Build());

      try
      {
         const string mqttSecret = "demo-cluster-mqtt-hmac-secret-32!";
         await using var syncA = new MqttTokenRevocationSync(clientA, options: new MqttPipelineOptions { NodeId = "node-a", HmacSecret = mqttSecret });
         await using var syncB = new MqttTokenRevocationSync(clientB, options: new MqttPipelineOptions { NodeId = "node-b", HmacSecret = mqttSecret });

         await syncA.StartAsync();
         await syncB.StartAsync();

         var revNodeA = new PipelinesRevocationBridge(syncA);
         var revNodeB = new PipelinesRevocationBridge(syncB);

         await RunApiKeysDemoAsync(symProvider, revNodeA, revNodeB, auditSink);
         await RunJwtAndPasetoWithSecretsRotationAndMqttRevocationAsync(secretsKeyRing, secretsAsymRing, symProvider, asymProvider, revNodeA, revNodeB, auditSink);
         RunTotpMfaDemo(symProvider, auditSink);
         RunActionTokensDemo(symProvider, revNodeA, auditSink);
         RunPasswordHashingAndPostQuantumJwtDemo(pepperProvider, auditSink);
      }
      finally
      {
         await clientB.DisconnectAsync(new DisconnectOptions());
         await clientA.DisconnectAsync(new DisconnectOptions());
         await broker.StopAsync();
      }

      await auditSink.FlushAsync();

      var records = memoryAuditSink.Snapshot();
      Console.WriteLine();
      Console.WriteLine($"[Beskar.Audit] Recorded {records.Count.ToString(CultureInfo.InvariantCulture)} tamper-evident audit entries (dropped={auditSink.TotalDropped.ToString(CultureInfo.InvariantCulture)}, failed={auditSink.TotalFailed.ToString(CultureInfo.InvariantCulture)}).");

      var scopes = records.GroupBy(static r => r.ScopeId).ToList();

      foreach (var group in scopes)
      {
         var ordered = group.OrderBy(static r => r.ScopeSequence.Value).ToList();
         var verify = await AuditChainVerifier.VerifyAsync(ToAsyncEnumerable(ordered));
         Console.WriteLine($"  Scope '{group.Key}': chain valid={verify.IsValid}, verified={verify.VerifiedCount.ToString(CultureInfo.InvariantCulture)}");
      }

      Console.WriteLine();
      Console.WriteLine("All demonstrations completed cleanly.");
   }

   private static void RunPermissionsDemo(
      PermissionPolicyEngine<PlatformPermissionMask> engine,
      IRolePermissionStore<PlatformPermissionMask> roleStore)
   {
      Console.WriteLine("1. [Beskar.Permissions] Compile-Time Flags128 Bitmask RBAC");
      var adminMask = PlatformPermissionMask.RoleAdmin;
      var compact = adminMask.ToCompactString();
      var implied = PlatformPermissionMask.OrdersDelete.ExpandImplications();

      Console.WriteLine($"   Admin role bits: {adminMask.Count.ToString(CultureInfo.InvariantCulture)} (compact='{compact}', has Impersonate={adminMask.Has(PlatformPermission.SecurityImpersonate)})");
      Console.WriteLine($"   OrdersDelete transitive closure: '{implied.ToScopeString()}'");

      var apiKeyScopeCeiling = PlatformPermissionMask.WildcardOrders;
      var ctx = new PrincipalPermissionContext<PlatformPermissionMask>(
         subjectId: "user-42",
         tenantId: "tenant-acme",
         grantedMask: roleStore.ResolveRoles(["Operator"], "tenant-acme"),
         explicitDenyMask: PlatformPermissionMask.OrdersDelete,
         hasScopeAttenuation: true,
         scopeAttenuationMask: apiKeyScopeCeiling,
         mfaVerifiedAtUtc: DateTimeOffset.UtcNow);

      var okReq = ctx.CreateRequest(PlatformPermissionMask.OrdersWrite | PlatformPermission.OrdersRead, targetTenantId: "tenant-acme", resource: "orders/99", action: "PUT");
      var okDecision = engine.Evaluate(in okReq);

      var attenuatedReq = ctx.CreateRequest(PlatformPermissionMask.WebhooksManage, targetTenantId: "tenant-acme", resource: "webhooks", action: "POST");
      var attenuatedDecision = engine.Evaluate(in attenuatedReq);

      Console.WriteLine($"   Operator + Orders* API key -> orders:write = {okDecision.IsAllowed}, webhooks:manage = {attenuatedDecision.IsAllowed} ({attenuatedDecision.DenyReason.ToFastString()})");
      Console.WriteLine();
   }

   private static async Task RunApiKeysDemoAsync(
      ISymmetricTokenKeyProvider symProvider,
      PipelinesRevocationBridge revNodeA,
      PipelinesRevocationBridge revNodeB,
      ITokenAuditSink auditSink)
   {
      Console.WriteLine("2. [Beskar.Tokens] Prefixed API Keys (bsk_live_...) + CRC-32 + Rotation + Cluster Revocation");
      var sharedStore = new InMemoryApiKeyStore();
      var nodeA = new ApiKeyService(sharedStore, symProvider, revNodeA, auditSink);
      var nodeB = new ApiKeyService(sharedStore, symProvider, revNodeB, auditSink);

      var created = await nodeA.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc-checkout",
         TenantId = "tenant-acme",
         Name = "Checkout Worker",
         Environment = ApiKeyEnvironment.Live,
         Scopes = ["orders:read", "orders:write"],
         PermissionMask = (PlatformPermissionMask.OrdersRead | PlatformPermission.OrdersWrite).ToCompactString(),
         AllowedCidrs = ["10.20.0.0/16"]
      });

      var plaintext = created.Success.PlaintextKey;
      var corrupted = plaintext[..^1] + (plaintext[^1] == 'A' ? 'B' : 'A');

      var crcFail = await nodeA.ValidateAsync(corrupted.AsMemory());
      var ipFail = await nodeA.ValidateAsync(plaintext.AsMemory(), new ApiKeyValidationRequest { RemoteIpAddress = "198.51.100.7" });
      var valid = await nodeA.ValidateAsync(plaintext.AsMemory(), new ApiKeyValidationRequest { RemoteIpAddress = "10.20.4.12", RequiredScopes = ["orders:write"] });

      Console.WriteLine($"   Issued key prefix/id: {created.Success.Record.Prefix}_{created.Success.Record.EnvironmentSegment}_{created.Success.Record.PublicId}_***");
      Console.WriteLine($"   Corrupted checksum -> {crcFail.Error.Code.ToFastString()} | Disallowed IP -> {ipFail.Error.Code.ToFastString()} | Valid IP+Scope -> {!valid.Failed}");

      var rotated = await nodeA.RotateAsync(created.Success.Record.PublicId, TimeSpan.FromHours(1));
      var oldDuringGrace = await nodeA.ValidateAsync(plaintext.AsMemory(), new ApiKeyValidationRequest { RemoteIpAddress = "10.20.4.12" });
      Console.WriteLine($"   Rotated key -> old still valid in grace={oldDuringGrace.Success.IsInRotationGracePeriod}, successor={rotated.Success.Record.PublicId}");

      await revNodeA.RevokeAndBroadcastAsync(rotated.Success.Record.PublicId, DateTimeOffset.UtcNow.AddHours(1));
      await WaitUntilAsync(() => revNodeB.IsRevoked(rotated.Success.Record.PublicId.AsSpan()));
      var nodeBCheck = await nodeB.ValidateAsync(rotated.Success.PlaintextKey.AsMemory(), new ApiKeyValidationRequest { RemoteIpAddress = "10.20.4.12" });
      Console.WriteLine($"   MQTT Cluster Revocation -> Node B rejects revoked key: {nodeBCheck.Error.Code.ToFastString()}");
      Console.WriteLine();
   }

   private static async Task RunJwtAndPasetoWithSecretsRotationAndMqttRevocationAsync(
      InMemoryKeyRing secretsKeyRing,
      AsymmetricSigningKeyRing secretsAsymRing,
      ISymmetricTokenKeyProvider symProvider,
      IAsymmetricTokenKeyProvider asymProvider,
      PipelinesRevocationBridge revNodeA,
      PipelinesRevocationBridge revNodeB,
      ITokenAuditSink auditSink)
   {
      Console.WriteLine("3. [Beskar.Tokens + Beskar.Secrets + Beskar.Pipelines.Mqtt] JWT ES384, PASETO v3/v4, Live Key Rotation & JWKS");

      var jwtA = new JwtTokenService(symProvider, asymProvider, revNodeA, auditSink);
      var jwtB = new JwtTokenService(symProvider, asymProvider, revNodeB, auditSink);
      var pasetoA = new PasetoTokenService(symProvider, asymProvider, revNodeA, auditSink);

      var jwtV1 = jwtA.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.ES384,
         Subject = "user-42",
         Issuer = "https://auth.beskar.dev",
         Audiences = ["orders-api"],
         TenantId = "tenant-acme",
         Scopes = ["orders:read", "orders:write"],
         Roles = ["Operator"],
         PermissionMask = PlatformPermissionMask.RoleOperator.ToCompactString(),
         AuthMethods = ["pwd", "mfa"]
      }).Success;

      secretsAsymRing.RotateKey("auth-ec");
      secretsKeyRing.RotateKey("auth-sym");

      var jwtV2 = jwtA.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.ES384,
         Subject = "user-42",
         Issuer = "https://auth.beskar.dev",
         Audiences = ["orders-api"],
         TenantId = "tenant-acme"
      }).Success;

      var jwtOpts = new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.ES384],
         ExpectedIssuer = "https://auth.beskar.dev",
         ExpectedAudience = "orders-api"
      };

      var v1Ok = jwtB.Validate(jwtV1!.AsSpan(), jwtOpts);
      var v2Ok = jwtB.Validate(jwtV2!.AsSpan(), jwtOpts);
      Console.WriteLine($"   After Beskar.Secrets rotation -> v1 valid via '{v1Ok.Success!.VerifiedKeyId}', v2 valid via '{v2Ok.Success!.VerifiedKeyId}'");
      Console.WriteLine($"   JWKS exported length: {jwtA.ExportJwksJson().Length.ToString(CultureInfo.InvariantCulture)} chars");

      var implicitAssertion = Encoding.UTF8.GetBytes("tenant-acme|session-991");
      var pasetoV4 = pasetoA.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         Subject = "user-42",
         Issuer = "https://auth.beskar.dev",
         Audience = "orders-api",
         TenantId = "tenant-acme",
         ImplicitAssertion = implicitAssertion
      }).Success;

      var pasetoV3Pub = pasetoA.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V3,
         Purpose = PasetoPurpose.Public,
         Subject = "user-42",
         Issuer = "https://auth.beskar.dev",
         Audience = "orders-api",
         TenantId = "tenant-acme",
         ImplicitAssertion = implicitAssertion
      }).Success;

      var v4Ok = pasetoA.Validate(pasetoV4!.AsSpan(), new PasetoValidationOptions { ImplicitAssertion = implicitAssertion });
      var v3PubOk = pasetoA.Validate(pasetoV3Pub!.AsSpan(), new PasetoValidationOptions { ImplicitAssertion = implicitAssertion });
      Console.WriteLine($"   PASETO v4.local verified via '{v4Ok.Success!.VerifiedKeyId}' | PASETO v3.public verified via '{v3PubOk.Success!.VerifiedKeyId}'");

      await revNodeA.RevokeAndBroadcastAsync(v2Ok.Success!.TokenId!, v2Ok.Success.ExpiresAtUtc!.Value);
      await WaitUntilAsync(() => revNodeB.IsRevoked(v2Ok.Success.TokenId!.AsSpan()));
      var revokedJwtCheck = jwtB.Validate(jwtV2!.AsSpan(), jwtOpts);
      Console.WriteLine($"   MQTT Cluster Revocation -> Node B rejects revoked JWT: {revokedJwtCheck.Error.Code.ToFastString()}");
      Console.WriteLine();
   }

   private static void RunTotpMfaDemo(ISymmetricTokenKeyProvider symProvider, ITokenAuditSink auditSink)
   {
      Console.WriteLine("4. [Beskar.Tokens] RFC 6238 TOTP / MFA Replay Protection & Single-Use Recovery Codes");
      var replayStore = new InMemoryMfaReplayStore();
      var totp = new TotpService(replayStore, symProvider, auditSink);

      var enrollment = totp.CreateEnrollment("BeskarCloud", "alice@acme.io").Success;
      Span<char> codeBuf = stackalloc char[6];
      Span<byte> secretBytes = stackalloc byte[32];
      Base32Codec.TryDecode(enrollment.SecretBase32.AsSpan(), secretBytes, out var secretLen);
      totp.TryComputeTotp(secretBytes[..secretLen], codeBuf, out _);

      var firstVerify = totp.VerifyTotpBase32(enrollment.SecretBase32.AsSpan(), codeBuf, subjectKey: "tenant-acme:alice");
      var replayVerify = totp.VerifyTotpBase32(enrollment.SecretBase32.AsSpan(), codeBuf, subjectKey: "tenant-acme:alice");

      var recovery = totp.GenerateRecoveryCodes(count: 5).Success;
      var recOk = totp.VerifyRecoveryCode(recovery.PlaintextCodes[0].AsSpan(), recovery.HashedCodes, subjectKey: "tenant-acme:alice");

      Console.WriteLine($"   Enrollment URI: {enrollment.OtpAuthUri[..Math.Min(64, enrollment.OtpAuthUri.Length)]}...");
      Console.WriteLine($"   First TOTP verify={!firstVerify.Failed} | Immediate replay={replayVerify.Error.Code.ToFastString()} | Recovery match index={recOk.Success.ToString(CultureInfo.InvariantCulture)}");
      Console.WriteLine();
   }

   private static void RunActionTokensDemo(
      ISymmetricTokenKeyProvider symProvider,
      ITokenRevocationProvider revProvider,
      ITokenAuditSink auditSink)
   {
      Console.WriteLine("5. [Beskar.Tokens] Encrypted One-Time Magic-Link & Verification Tokens");
      var consumptionStore = new InMemoryOneTimeTokenConsumptionStore();
      var actions = new ActionTokenService(symProvider, consumptionStore, revProvider, auditSink);

      var issued = actions.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.MagicLinkLogin,
         SubjectId = "user-42",
         TenantId = "tenant-acme",
         Target = "alice@acme.io",
         EncryptPayload = true,
         SingleUse = true,
         BindingContext = "browser-session-hash-77"
      }).Success;

      var leaksEmail = issued.Token.Contains("alice", StringComparison.OrdinalIgnoreCase);
      var wrongPurpose = actions.Validate(issued.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.PasswordReset,
         BindingContext = "browser-session-hash-77"
      });
      var consumed = actions.Validate(issued.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.MagicLinkLogin,
         ExpectedTarget = "alice@acme.io",
         BindingContext = "browser-session-hash-77",
         Consume = true
      });
      var secondUse = actions.Validate(issued.Token.AsSpan(), new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.MagicLinkLogin,
         ExpectedTarget = "alice@acme.io",
         BindingContext = "browser-session-hash-77",
         Consume = true
      });

      Console.WriteLine($"   Encrypted magic-link leaks email in URL={leaksEmail} | Wrong purpose={wrongPurpose.Error.Code.ToFastString()} | 1st consume={!consumed.Failed} | 2nd consume={secondUse.Error.Code.ToFastString()}");
      Console.WriteLine();
   }

   private static void RunPasswordHashingAndPostQuantumJwtDemo(
      IPasswordPepperProvider pepperProvider,
      ITokenAuditSink auditSink)
   {
      Console.WriteLine("6. [Beskar.Tokens] RFC 9106 Argon2id Password Hashing & FIPS 204 ML-DSA-65 Post-Quantum JWT");
      var hasher = new Argon2idPasswordHasher(pepperProvider, PasswordHasherOptions.OwaspInteractive, auditSink);
      var accountBinding = Encoding.UTF8.GetBytes("tenant-acme|user-42");

      var hashResult = hasher.HashPassword("Beskar-Mandalore-2026!".AsSpan(), accountBinding);
      var phcHash = hashResult.Success!;
      var okVerify = hasher.VerifyPassword("Beskar-Mandalore-2026!".AsSpan(), phcHash.AsSpan(), accountBinding);
      var wrongBinding = hasher.VerifyPassword("Beskar-Mandalore-2026!".AsSpan(), phcHash.AsSpan(), "tenant-acme|other-user"u8);

      Console.WriteLine($"   Argon2id PHC prefix: {phcHash[..Math.Min(54, phcHash.Length)]}...");
      Console.WriteLine($"   Verify matching binding={okVerify.IsValid} (pepper='{okVerify.PepperKeyId}') | Swapped account binding={wrongBinding.IsValid}");

      if (MLDsa.IsSupported)
      {
         using var pqKeys = new InMemoryAsymmetricTokenKeyProvider();
         pqKeys.GenerateKey("pq-mldsa65-v1", AsymmetricKeyAlgorithm.MLDsa65, makeActive: true);
         var pqJwtService = new JwtTokenService(symmetricKeyProvider: null, asymmetricKeyProvider: pqKeys, auditSink: auditSink);

         var pqJwt = pqJwtService.Issue(new JwtIssueRequest
         {
            Algorithm = JwtAlgorithm.MLDsa65,
            Subject = "user-42",
            Issuer = "https://auth.beskar.dev",
            Audiences = ["orders-api"],
            TenantId = "tenant-acme"
         }).Success!;

         var pqValid = pqJwtService.Validate(pqJwt.AsSpan(), new JwtValidationOptions
         {
            AllowedAlgorithms = [JwtAlgorithm.MLDsa65],
            ExpectedIssuer = "https://auth.beskar.dev",
            ExpectedAudience = "orders-api"
         });

         var pqJwks = pqJwtService.ExportJwksJson();
         Console.WriteLine($"   ML-DSA-65 JWT verified={!pqValid.Failed} via '{pqValid.Success!.VerifiedKeyId}' (tokenLen={pqJwt.Length.ToString(CultureInfo.InvariantCulture)}, AKP JWKS={pqJwks.Contains("\"kty\":\"AKP\"", StringComparison.Ordinal)})");
      }
      else
      {
         Console.WriteLine("   ML-DSA-65 skipped: OS crypto backend does not report FIPS 204 ML-DSA support.");
      }
   }

   private static async Task WaitUntilAsync(Func<bool> predicate)
   {
      var deadline = DateTimeOffset.UtcNow.AddSeconds(5);

      while (!predicate() && DateTimeOffset.UtcNow < deadline)
      {
         await Task.Delay(10).ConfigureAwait(false);
      }
   }

   private static async IAsyncEnumerable<AuditRecord> ToAsyncEnumerable(IReadOnlyList<AuditRecord> list)
   {
      for (var i = 0; i < list.Count; i++)
      {
         yield return list[i];
         await Task.Yield();
      }
   }
}
