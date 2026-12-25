using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Beskar.Tokens.ActionTokens;
using Beskar.Tokens.ApiKeys;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Mfa;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Stores;

namespace Beskar.Tokens.Benchmarks;

/// <summary>
/// Allocation and latency benchmarks for <c>Beskar.Tokens</c> parsing and cryptographic validation hot paths
/// (API keys, TOTP, JWT HS256/EdDSA/ES256/ML-DSA-65, PASETO v3/v4, and AES-256-GCM action tokens).
/// </summary>
[MemoryDiagnoser]
public class TokenValidationBenchmarks
{
   private InMemorySymmetricTokenKeyProvider _symKeys = null!;
   private InMemoryAsymmetricTokenKeyProvider _asymKeys = null!;
   private ApiKeyService _apiKeys = null!;
   private JwtTokenService _jwt = null!;
   private PasetoTokenService _paseto = null!;
   private TotpService _totp = null!;
   private ActionTokenService _actions = null!;

   private ApiKeyValidationRequest _apiKeyVerifyReq = null!;
   private JwtValidationOptions _jwtHs256Opts = null!;
   private JwtValidationOptions _jwtEdDsaOpts = null!;
   private JwtValidationOptions _jwtEs256Opts = null!;
   private JwtValidationOptions _jwtMlDsa65Opts = null!;
   private ActionTokenVerificationRequest _actionVerifyReq = null!;

   private string _apiKey = string.Empty;
   private string _jwtHs256 = string.Empty;
   private string _jwtEdDsa = string.Empty;
   private string _jwtEs256 = string.Empty;
   private string _jwtMlDsa65 = string.Empty;
   private string _pasetoV4Local = string.Empty;
   private string _pasetoV3Local = string.Empty;
   private string _actionToken = string.Empty;
   private byte[] _totpSecret = [];
   private bool _mlDsaSupported;

   /// <summary>Initializes key providers, services, pre-issued tokens, and reusable validation policies.</summary>
   [GlobalSetup]
   public void Setup()
   {
      _symKeys = InMemorySymmetricTokenKeyProvider.CreateRandom(32, "bench");
      _asymKeys = new InMemoryAsymmetricTokenKeyProvider();
      _asymKeys.GenerateKey("ec-p256", AsymmetricKeyAlgorithm.EcdsaP256);
      _asymKeys.GenerateKey("ed25519", AsymmetricKeyAlgorithm.Ed25519);

      _mlDsaSupported = MLDsa.IsSupported;

      if (_mlDsaSupported)
      {
         _asymKeys.GenerateKey("mldsa65", AsymmetricKeyAlgorithm.MLDsa65);
      }

      _apiKeys = new ApiKeyService(new InMemoryApiKeyStore(), _symKeys);
      _jwt = new JwtTokenService(_symKeys, _asymKeys);
      _paseto = new PasetoTokenService(_symKeys, _asymKeys);
      _totp = new TotpService();
      _actions = new ActionTokenService(_symKeys, new InMemoryOneTimeTokenConsumptionStore());

      SetupApiKey();
      SetupJwts();
      SetupPasetoAndActions();

      if (!ApiKeyParserTryParseAndCrc32()
         || !ApiKeyFullValidate()
         || !TotpComputeCode()
         || !JwtValidateHs256()
         || !JwtValidateEdDsa()
         || !JwtValidateEs256()
         || (_mlDsaSupported && !JwtValidateMlDsa65())
         || !PasetoValidateV4Local()
         || !PasetoValidateV3Local()
         || !ActionTokenValidateEncrypted())
      {
         throw new InvalidOperationException("Token validation benchmark setup sanity check failed.");
      }
   }

   /// <summary>Disposes key providers after benchmarking.</summary>
   [GlobalCleanup]
   public void Cleanup()
   {
      _symKeys.Dispose();
      _asymKeys.Dispose();
   }

   /// <summary>Zero-allocation API key span parsing and CRC-32 validation.</summary>
   [Benchmark(Baseline = true)]
   public bool ApiKeyParserTryParseAndCrc32()
      => ApiKeyParser.TryParse(_apiKey.AsSpan(), out _, out _);

   /// <summary>Full API key validation including store lookup and constant-time HMAC-SHA256 verification.</summary>
   [Benchmark]
   public bool ApiKeyFullValidate()
      => !_apiKeys.ValidateAsync(_apiKey.AsMemory(), _apiKeyVerifyReq).Result.Failed;

   /// <summary>Zero-allocation RFC 6238 TOTP code computation.</summary>
   [Benchmark]
   public bool TotpComputeCode()
   {
      Span<char> dest = stackalloc char[6];
      return _totp.TryComputeTotp(_totpSecret, dest, out _);
   }

   /// <summary>Span-based JWT HS256 validation.</summary>
   [Benchmark]
   public bool JwtValidateHs256()
      => !_jwt.Validate(_jwtHs256.AsSpan(), _jwtHs256Opts).Failed;

   /// <summary>Span-based JWT EdDSA (Ed25519) validation.</summary>
   [Benchmark]
   public bool JwtValidateEdDsa()
      => !_jwt.Validate(_jwtEdDsa.AsSpan(), _jwtEdDsaOpts).Failed;

   /// <summary>Span-based JWT ES256 (ECDSA P-256) validation.</summary>
   [Benchmark]
   public bool JwtValidateEs256()
      => !_jwt.Validate(_jwtEs256.AsSpan(), _jwtEs256Opts).Failed;

   /// <summary>Span-based post-quantum FIPS 204 ML-DSA-65 JWT validation.</summary>
   [Benchmark]
   public bool JwtValidateMlDsa65()
      => !_mlDsaSupported || !_jwt.Validate(_jwtMlDsa65.AsSpan(), _jwtMlDsa65Opts).Failed;

   /// <summary>PASETO v4.local decryption and authentication (XChaCha20 + BLAKE2b).</summary>
   [Benchmark]
   public bool PasetoValidateV4Local()
      => !_paseto.Validate(_pasetoV4Local.AsSpan()).Failed;

   /// <summary>PASETO v3.local decryption and authentication (AES-256-CTR + HMAC-SHA384).</summary>
   [Benchmark]
   public bool PasetoValidateV3Local()
      => !_paseto.Validate(_pasetoV3Local.AsSpan()).Failed;

   /// <summary>Encrypted AES-256-GCM magic-link action token validation (peek mode).</summary>
   [Benchmark]
   public bool ActionTokenValidateEncrypted()
      => !_actions.Validate(_actionToken.AsSpan(), _actionVerifyReq).Failed;

   private void SetupApiKey()
   {
      _apiKey = _apiKeys.CreateAsync(new ApiKeyCreateRequest
      {
         OwnerId = "svc-1",
         Scopes = ["orders:read", "orders:write"]
      }).AsTask().GetAwaiter().GetResult().Success.PlaintextKey;

      _apiKeyVerifyReq = new ApiKeyValidationRequest { UpdateLastUsed = false };
   }

   private void SetupJwts()
   {
      _jwtHs256Opts = new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.HS256],
         ExpectedIssuer = "beskar",
         ExpectedAudience = "api"
      };

      _jwtEdDsaOpts = new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.EdDSA],
         ExpectedIssuer = "beskar",
         ExpectedAudience = "api"
      };

      _jwtEs256Opts = new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.ES256],
         ExpectedIssuer = "beskar",
         ExpectedAudience = "api"
      };

      _jwtMlDsa65Opts = new JwtValidationOptions
      {
         AllowedAlgorithms = [JwtAlgorithm.MLDsa65],
         ExpectedIssuer = "beskar",
         ExpectedAudience = "api"
      };

      _jwtHs256 = _jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         Subject = "user-1",
         Issuer = "beskar",
         Audiences = ["api"],
         Scopes = ["orders:read", "orders:write"]
      }).Success!;

      _jwtEdDsa = _jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.EdDSA,
         KeyId = "ed25519",
         Subject = "user-1",
         Issuer = "beskar",
         Audiences = ["api"],
         Scopes = ["orders:read", "orders:write"]
      }).Success!;

      _jwtEs256 = _jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.ES256,
         KeyId = "ec-p256",
         Subject = "user-1",
         Issuer = "beskar",
         Audiences = ["api"],
         Scopes = ["orders:read", "orders:write"]
      }).Success!;

      if (_mlDsaSupported)
      {
         _jwtMlDsa65 = _jwt.Issue(new JwtIssueRequest
         {
            Algorithm = JwtAlgorithm.MLDsa65,
            KeyId = "mldsa65",
            Subject = "user-1",
            Issuer = "beskar",
            Audiences = ["api"],
            Scopes = ["orders:read", "orders:write"]
         }).Success!;
      }
   }

   private void SetupPasetoAndActions()
   {
      _pasetoV4Local = _paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         Subject = "user-1",
         Issuer = "beskar",
         Audience = "api"
      }).Success!;

      _pasetoV3Local = _paseto.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V3,
         Purpose = PasetoPurpose.Local,
         Subject = "user-1",
         Issuer = "beskar",
         Audience = "api"
      }).Success!;

      _totpSecret = RandomNumberGenerator.GetBytes(20);

      _actionToken = _actions.Issue(new ActionTokenRequest
      {
         Purpose = ActionTokenPurpose.MagicLinkLogin,
         SubjectId = "user-1",
         Target = "alice@acme.io",
         EncryptPayload = true,
         SingleUse = false,
         MaxUses = int.MaxValue
      }).Success.Token;

      _actionVerifyReq = new ActionTokenVerificationRequest
      {
         ExpectedPurpose = ActionTokenPurpose.MagicLinkLogin,
         ExpectedTarget = "alice@acme.io",
         Consume = false
      };
   }
}
