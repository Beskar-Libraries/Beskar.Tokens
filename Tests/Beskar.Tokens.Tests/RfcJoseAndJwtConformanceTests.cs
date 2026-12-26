using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Jwt;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class RfcJoseAndJwtConformanceTests
{
   [Test]
   public async Task JwtServiceVerifiesOfficialRfc7515AppendixA1Hs256A2Rs256A3Es256AndA4Es512Vectors()
   {
      var clock = new DeterministicTestClock(DateTimeOffset.FromUnixTimeSeconds(1300819000));

      const string a1KeyB64 = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";
      var a1KeyBytes = DecodeBase64Url(a1KeyB64);
      const string a1CompactJws =
         "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9." +
         "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ." +
         "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

      using var sym = new InMemorySymmetricTokenKeyProvider("rfc7515-a1", a1KeyBytes, clock);
      var hsJwt = new JwtTokenService(symmetricKeyProvider: sym, timeProvider: clock);
      var a1Res = hsJwt.Validate(a1CompactJws.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });

      await Assert.That(a1Res.Failed).IsFalse();
      await Assert.That(a1Res.Success!.Header.Algorithm).IsEqualTo(JwtAlgorithm.HS256);
      await Assert.That(a1Res.Success.Header.Type).IsEqualTo("JWT");
      await Assert.That(a1Res.Success.Issuer).IsEqualTo("joe");
      await Assert.That(a1Res.Success.ExpiresAtUtc).IsEqualTo(DateTimeOffset.FromUnixTimeSeconds(1300819380));
      await Assert.That(a1Res.Success.CustomClaims.Single(static c => c.Name == "http://example.com/is_root").Value).IsEqualTo("true");

      const string a2Modulus =
         "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp" +
         "-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOW" +
         "vG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUs" +
         "LA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9k" +
         "G4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2" +
         "PAcDTW9gb54h4FRWyuXpoQ";
      const string a2CompactJws =
         "eyJhbGciOiJSUzI1NiJ9." +
         "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ." +
         "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7" +
         "AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4" +
         "BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K" +
         "0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv" +
         "hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB" +
         "p0igcN_IoypGlUPQGe77Rw";

      const string a3CompactJws =
         "eyJhbGciOiJFUzI1NiJ9." +
         "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ." +
         "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

      var jwksJson =
         "{\"keys\":[" +
         $"{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"rfc7515-a2\",\"alg\":\"RS256\",\"n\":\"{a2Modulus}\",\"e\":\"AQAB\"}}," +
         "{\"kty\":\"EC\",\"use\":\"sig\",\"kid\":\"rfc7515-a3\",\"alg\":\"ES256\",\"crv\":\"P-256\",\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\",\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\"}," +
         "{\"kty\":\"EC\",\"use\":\"sig\",\"kid\":\"rfc7515-a4\",\"alg\":\"ES512\",\"crv\":\"P-521\",\"x\":\"AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk\",\"y\":\"ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2\"}" +
         "]}";

      using var asym = new InMemoryAsymmetricTokenKeyProvider(clock);
      var importRes = asym.ImportJwksJson(jwksJson.AsSpan());
      await Assert.That(importRes.Failed).IsFalse();
      await Assert.That(importRes.Success).IsEqualTo(3);

      var asymJwt = new JwtTokenService(asymmetricKeyProvider: asym, timeProvider: clock);

      var a2Res = asymJwt.Validate(a2CompactJws.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.RS256] });
      await Assert.That(a2Res.Failed).IsFalse();
      await Assert.That(a2Res.Success!.VerifiedKeyId).IsEqualTo("rfc7515-a2");
      await Assert.That(a2Res.Success.Issuer).IsEqualTo("joe");

      var a3Res = asymJwt.Validate(a3CompactJws.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.ES256] });
      await Assert.That(a3Res.Failed).IsFalse();
      await Assert.That(a3Res.Success!.VerifiedKeyId).IsEqualTo("rfc7515-a3");
      await Assert.That(a3Res.Success.Issuer).IsEqualTo("joe");

      var a4SigningInput = Encoding.ASCII.GetBytes("eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA");
      var a4Sig = DecodeBase64Url(
         "AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZq" +
         "wqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8Kp" +
         "EHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn");
      var a4Verify = asym.TryVerifyJwt(JwtAlgorithm.ES512, "rfc7515-a4".AsSpan(), a4SigningInput, a4Sig);
      await Assert.That(a4Verify.Failed).IsFalse();
      await Assert.That(a4Verify.Success).IsEqualTo("rfc7515-a4");

      a4Sig[0] ^= 0x01;
      var a4Tampered = asym.TryVerifyJwt(JwtAlgorithm.ES512, "rfc7515-a4".AsSpan(), a4SigningInput, a4Sig);
      await Assert.That(a4Tampered.Failed).IsTrue();
      await Assert.That(a4Tampered.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);
   }

   [Test]
   public async Task AsymmetricProviderAndEd25519MatchOfficialRfc8037AppendixA1A2A4Vectors()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      const string rfc8037PrivateD = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
      const string rfc8037PublicX = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
      const string rfc8037SigningInput = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc";
      const string rfc8037ExpectedSig = "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";

      using var signer = new InMemoryAsymmetricTokenKeyProvider(clock);
      var seed = DecodeBase64Url(rfc8037PrivateD);
      var expectedPub = DecodeBase64Url(rfc8037PublicX);
      var info = signer.ImportEd25519Seed("rfc8037-ed", seed, makeActive: true);
      await Assert.That(info.PublicKeyBytes.AsSpan().SequenceEqual(expectedPub)).IsTrue();

      var sigBuf = new byte[64];
      var signRes = signer.TrySignJwt(JwtAlgorithm.EdDSA, Encoding.ASCII.GetBytes(rfc8037SigningInput), sigBuf, out var sigLen, "rfc8037-ed");
      await Assert.That(signRes.Failed).IsFalse();
      await Assert.That(sigLen).IsEqualTo(64);
      await Assert.That(EncodeBase64Url(sigBuf)).IsEqualTo(rfc8037ExpectedSig);

      using var verifier = new InMemoryAsymmetricTokenKeyProvider(clock);
      var jwks = $"{{\"keys\":[{{\"kty\":\"OKP\",\"use\":\"sig\",\"kid\":\"rfc8037-ed\",\"alg\":\"EdDSA\",\"crv\":\"Ed25519\",\"x\":\"{rfc8037PublicX}\"}}]}}";
      var importRes = verifier.ImportJwksJson(jwks.AsSpan());
      await Assert.That(importRes.Failed).IsFalse();
      await Assert.That(importRes.Success).IsEqualTo(1);

      var verifyRes = verifier.TryVerifyJwt(
         JwtAlgorithm.EdDSA,
         "rfc8037-ed".AsSpan(),
         Encoding.ASCII.GetBytes(rfc8037SigningInput),
         DecodeBase64Url(rfc8037ExpectedSig));
      await Assert.That(verifyRes.Failed).IsFalse();
      await Assert.That(verifyRes.Success).IsEqualTo("rfc8037-ed");
   }

   [Test]
   public async Task JwksImporterEnforcesRfc7517Rfc7518AndFips204AkpKeyConstraints()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      using var provider = new InMemoryAsymmetricTokenKeyProvider(clock);

      var nonSigJwks =
         "{\"keys\":[" +
         "{\"kty\":\"OKP\",\"use\":\"enc\",\"kid\":\"enc-skip\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}," +
         "{\"kty\":\"OKP\",\"key_ops\":[\"encrypt\"],\"kid\":\"op-skip\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}," +
         "{\"kty\":\"RSA\",\"alg\":\"RSA-OAEP-256\",\"kid\":\"jwe-skip\",\"n\":\"AAAA\",\"e\":\"AQAB\"}," +
         "{\"kty\":\"OKP\",\"use\":\"sig\",\"key_ops\":[\"verify\"],\"kid\":\"valid-ed\",\"alg\":\"EdDSA\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}" +
         "]}";

      var importSkipped = provider.ImportJwksJson(nonSigJwks.AsSpan());
      await Assert.That(importSkipped.Failed).IsFalse();
      await Assert.That(importSkipped.Success).IsEqualTo(1);
      await Assert.That(provider.GetPublicKeys().Count).IsEqualTo(1);
      await Assert.That(provider.GetPublicKeys()[0].KeyId).IsEqualTo("valid-ed");

      var leadingZeroModulus = new byte[257];
      leadingZeroModulus[0] = 0x00;
      leadingZeroModulus[1] = 0xC1;
      leadingZeroModulus[256] = 0x01;
      var badLeadZeroN = EncodeBase64Url(leadingZeroModulus);

      var shortModulus = new byte[128];
      shortModulus[0] = 0xC1;
      shortModulus[127] = 0x01;
      var badShortN = EncodeBase64Url(shortModulus);

      var validModulus = new byte[256];
      validModulus[0] = 0xC1;
      validModulus[255] = 0x01;
      var validN = EncodeBase64Url(validModulus);

      string[] rejectedJwks =
      [
         "{\"keys\":[{\"kty\":\"OKP\",\"use\":\"\",\"kid\":\"empty-use\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}",
         "{\"keys\":[{\"kty\":\"OKP\",\"use\":\"sig\",\"kid\":\"wrong-alg\",\"alg\":\"ES256\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}",
         "{\"keys\":[{\"kty\":\"OKP\",\"use\":\"sig\",\"kid\":\"small-order\",\"alg\":\"EdDSA\",\"crv\":\"Ed25519\",\"x\":\"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}]}",
         "{\"keys\":[{\"kty\":\"EC\",\"use\":\"sig\",\"kid\":\"ec-mismatch\",\"alg\":\"ES384\",\"crv\":\"P-256\",\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\",\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\"}]}",
         "{\"keys\":[{\"kty\":\"EC\",\"use\":\"sig\",\"kid\":\"ec-offcurve\",\"alg\":\"ES256\",\"crv\":\"P-256\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"y\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}]}",
         "{\"keys\":[{\"kty\":\"EC\",\"use\":\"sig\",\"kid\":\"ec-short\",\"alg\":\"ES256\",\"crv\":\"P-256\",\"x\":\"AAAA\",\"y\":\"AAAA\"}]}",
         $"{{\"keys\":[{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"rsa-leadzero\",\"alg\":\"RS256\",\"n\":\"{badLeadZeroN}\",\"e\":\"AQAB\"}}]}}",
         $"{{\"keys\":[{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"rsa-1024\",\"alg\":\"RS256\",\"n\":\"{badShortN}\",\"e\":\"AQAB\"}}]}}",
         $"{{\"keys\":[{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"rsa-even-e\",\"alg\":\"RS256\",\"n\":\"{validN}\",\"e\":\"Ag\"}}]}}",
         $"{{\"keys\":[{{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"rsa-e1\",\"alg\":\"RS256\",\"n\":\"{validN}\",\"e\":\"AQ\"}}]}}"
      ];

      for (var i = 0; i < rejectedJwks.Length; i++)
      {
         using var isolated = new InMemoryAsymmetricTokenKeyProvider(clock);
         var res = isolated.ImportJwksJson(rejectedJwks[i].AsSpan());
         await Assert.That(res.Failed).IsTrue();
         await Assert.That(res.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);
      }

      if (MLDsa.IsSupported)
      {
         (AsymmetricKeyAlgorithm KeyAlg, JwtAlgorithm JwtAlg, string AlgName, int PubBytes, int SigBytes)[] pqcSpecs =
         [
            (AsymmetricKeyAlgorithm.MLDsa44, JwtAlgorithm.MLDsa44, "ML-DSA-44", 1312, 2420),
            (AsymmetricKeyAlgorithm.MLDsa65, JwtAlgorithm.MLDsa65, "ML-DSA-65", 1952, 3309),
            (AsymmetricKeyAlgorithm.MLDsa87, JwtAlgorithm.MLDsa87, "ML-DSA-87", 2592, 4627)
         ];

         for (var i = 0; i < pqcSpecs.Length; i++)
         {
            var spec = pqcSpecs[i];
            using var pqcIssuer = new InMemoryAsymmetricTokenKeyProvider(clock);
            var gen = pqcIssuer.GenerateKey($"akp-{i}", spec.KeyAlg, makeActive: true);
            await Assert.That(gen.PublicKeyBytes.Length).IsEqualTo(spec.PubBytes);

            var jwtSvc = new JwtTokenService(asymmetricKeyProvider: pqcIssuer, timeProvider: clock);
            var token = jwtSvc.Issue(new JwtIssueRequest
            {
               Algorithm = spec.JwtAlg,
               Subject = "pqc-sub",
               Lifetime = TimeSpan.FromMinutes(5)
            }).Success!;

            var sigSeg = token[(token.LastIndexOf('.') + 1)..];
            var okSigLen = StrictBase64Url.TryGetExactDecodedLength(sigSeg.Length, out var actualSigBytes);
            await Assert.That(okSigLen).IsTrue();
            await Assert.That(actualSigBytes).IsEqualTo(spec.SigBytes);

            var exportedJwks = jwtSvc.ExportJwksJson();
            await Assert.That(exportedJwks.Contains("\"kty\":\"AKP\"", StringComparison.Ordinal)).IsTrue();
            await Assert.That(exportedJwks.Contains($"\"alg\":\"{spec.AlgName}\"", StringComparison.Ordinal)).IsTrue();

            using var pqcVerifier = new InMemoryAsymmetricTokenKeyProvider(clock);
            var imported = pqcVerifier.ImportJwksJson(exportedJwks.AsSpan());
            await Assert.That(imported.Failed).IsFalse();
            await Assert.That(imported.Success).IsEqualTo(1);

            var verifierJwt = new JwtTokenService(asymmetricKeyProvider: pqcVerifier, timeProvider: clock);
            var verified = verifierJwt.Validate(token.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [spec.JwtAlg] });
            await Assert.That(verified.Failed).IsFalse();
         }
      }
   }

   [Test]
   public async Task JwtEnforcesRfc7515CritRfc7519ClaimsRfc8725BcpRfc9068TypAndRfc8259StrictJson()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var key64 = new byte[64];

      for (var i = 0; i < key64.Length; i++)
      {
         key64[i] = (byte)(0x21 + i);
      }

      using var sym = new InMemorySymmetricTokenKeyProvider("hs-k1", key64, clock);
      var jwt = new JwtTokenService(symmetricKeyProvider: sym, timeProvider: clock);

      var nowUnix = clock.GetUtcNow().ToUnixTimeSeconds();
      var expUnix = nowUnix + 300;

      string[] critHeaders =
      [
         "{\"alg\":\"HS256\",\"kid\":\"hs-k1\",\"crit\":[\"exp\"]}",
         "{\"alg\":\"HS256\",\"kid\":\"hs-k1\",\"crit\":[\"x-custom\"],\"x-custom\":true}",
         "{\"alg\":\"HS256\",\"kid\":\"hs-k1\",\"crit\":[]}",
         "{\"alg\":\"HS256\",\"kid\":\"hs-k1\",\"crit\":\"bad\"}"
      ];

      var validPayload = $"{{\"sub\":\"alice\",\"exp\":{expUnix}}}";

      for (var i = 0; i < critHeaders.Length; i++)
      {
         var token = BuildHs256Jwt(key64, critHeaders[i], validPayload);
         var res = jwt.Validate(token.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });
         await Assert.That(res.Failed).IsTrue();
         await Assert.That(res.Error.Code).IsEqualTo(TokenErrorCode.InvalidHeader);
      }

      string[] algNoneVariants =
      [
         "{\"alg\":\"none\"}",
         "{\"alg\":\"None\"}",
         "{\"alg\":\"NONE\"}"
      ];

      for (var i = 0; i < algNoneVariants.Length; i++)
      {
         var hB64 = EncodeBase64Url(Encoding.UTF8.GetBytes(algNoneVariants[i]));
         var pB64 = EncodeBase64Url(Encoding.UTF8.GetBytes(validPayload));
         var emptySigToken = $"{hB64}.{pB64}.";
         var fakeSigToken = $"{hB64}.{pB64}.{EncodeBase64Url(new byte[32])}";

         await Assert.That(jwt.Validate(emptySigToken.AsSpan()).Failed).IsTrue();
         var fakeRes = jwt.Validate(fakeSigToken.AsSpan());
         await Assert.That(fakeRes.Failed).IsTrue();
         await Assert.That(fakeRes.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedAlgorithm);
      }

      var atJwtToken = jwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS256,
         Type = "at+jwt",
         Subject = "alice",
         Audiences = ["api-a", "api-b"],
         Lifetime = TimeSpan.FromMinutes(5)
      }).Success!;

      var typMatch = jwt.Validate(
         atJwtToken.AsSpan(),
         new JwtValidationOptions
         {
            AllowedAlgorithms = [JwtAlgorithm.HS256],
            RequiredType = "AT+JWT",
            ExpectedAudience = "api-b"
         });
      await Assert.That(typMatch.Failed).IsFalse();

      var typMismatch = jwt.Validate(
         atJwtToken.AsSpan(),
         new JwtValidationOptions
         {
            AllowedAlgorithms = [JwtAlgorithm.HS256],
            RequiredType = "JWT"
         });
      await Assert.That(typMismatch.Failed).IsTrue();
      await Assert.That(typMismatch.Error.Code).IsEqualTo(TokenErrorCode.InvalidHeader);

      var exactExpiryToken = BuildHs256Jwt(key64, "{\"alg\":\"HS256\",\"kid\":\"hs-k1\"}", $"{{\"sub\":\"alice\",\"exp\":{nowUnix}}}");
      var exactExpiryRes = jwt.Validate(
         exactExpiryToken.AsSpan(),
         new JwtValidationOptions
         {
            AllowedAlgorithms = [JwtAlgorithm.HS256],
            ClockSkew = TimeSpan.Zero
         });
      await Assert.That(exactExpiryRes.Failed).IsTrue();
      await Assert.That(exactExpiryRes.Error.Code).IsEqualTo(TokenErrorCode.Expired);

      var stringExpToken = BuildHs256Jwt(key64, "{\"alg\":\"HS256\",\"kid\":\"hs-k1\"}", "{\"sub\":\"alice\",\"exp\":\"1893456000\"}");
      var stringExpRes = jwt.Validate(stringExpToken.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });
      await Assert.That(stringExpRes.Failed).IsTrue();
      await Assert.That(stringExpRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);

      var floatExpToken = BuildHs256Jwt(key64, "{\"alg\":\"HS256\",\"kid\":\"hs-k1\"}", $"{{\"sub\":\"alice\",\"exp\":{expUnix}.75}}");
      var floatExpRes = jwt.Validate(floatExpToken.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });
      await Assert.That(floatExpRes.Failed).IsFalse();
      await Assert.That(floatExpRes.Success!.ExpiresAtUtc).IsEqualTo(DateTimeOffset.FromUnixTimeSeconds(expUnix));

      string[] rfc8259BadJsonPayloads =
      [
         $"{{\"sub\":\"alice\",\"sub\":\"bob\",\"exp\":{expUnix}}}",
         $"{{\"sub\":\"alice\",\"\\u0073ub\":\"bob\",\"exp\":{expUnix}}}",
         $"{{\"sub\":\"alice\",\"nested\":{{\"a\":1,\"a\":2}},\"exp\":{expUnix}}}",
         $"{{\"sub\":\"alice\",\"exp\":{expUnix},}}",
         $"{{\"sub\":\"alice\",\"exp\":{expUnix}/*comment*/}}",
         $"{{\"sub\":\"alice\",\"exp\":{expUnix}}}trailing",
         "{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":1}}}}}"
      ];

      for (var i = 0; i < rfc8259BadJsonPayloads.Length; i++)
      {
         var rawBytes = Encoding.UTF8.GetBytes(rfc8259BadJsonPayloads[i]);
         await Assert.That(StrictJsonClaimsCodec.TryValidateNoDuplicateKeysAndDepth(rawBytes, maxDepth: 4)).IsFalse();

         var badTok = BuildHs256Jwt(key64, "{\"alg\":\"HS256\",\"kid\":\"hs-k1\"}", rfc8259BadJsonPayloads[i]);
         var badRes = jwt.Validate(badTok.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [JwtAlgorithm.HS256] });
         await Assert.That(badRes.Failed).IsTrue();
         await Assert.That(badRes.Error.Code).IsEqualTo(TokenErrorCode.InvalidPayload);
      }

      using var shortKeySym = new InMemorySymmetricTokenKeyProvider("short-32", key64[..32], clock);
      var shortJwt = new JwtTokenService(symmetricKeyProvider: shortKeySym, timeProvider: clock);
      var hs384WithShortKey = shortJwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS384,
         Subject = "alice",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(hs384WithShortKey.Failed).IsTrue();
      await Assert.That(hs384WithShortKey.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);

      var hs512WithShortKey = shortJwt.Issue(new JwtIssueRequest
      {
         Algorithm = JwtAlgorithm.HS512,
         Subject = "alice",
         Lifetime = TimeSpan.FromMinutes(5)
      });
      await Assert.That(hs512WithShortKey.Failed).IsTrue();
      await Assert.That(hs512WithShortKey.Error.Code).IsEqualTo(TokenErrorCode.KeyPurposeMismatch);
   }

   [Test]
   public async Task AllRfc7518Rfc8037AndFips204JwsAlgorithmsEmitExactWireNamesSignatureSizesAndJwksRoundTrips()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var symKey = new byte[64];

      for (var i = 0; i < symKey.Length; i++)
      {
         symKey[i] = (byte)(0xA0 + i);
      }

      using var sym = new InMemorySymmetricTokenKeyProvider("sym-64", symKey, clock);
      using var asym = new InMemoryAsymmetricTokenKeyProvider(clock);
      asym.GenerateKey("rsa-2048", AsymmetricKeyAlgorithm.Rsa2048, makeActive: true);
      asym.GenerateKey("ec-256", AsymmetricKeyAlgorithm.EcdsaP256, makeActive: true);
      asym.GenerateKey("ec-384", AsymmetricKeyAlgorithm.EcdsaP384, makeActive: true);
      asym.GenerateKey("ec-521", AsymmetricKeyAlgorithm.EcdsaP521, makeActive: true);
      asym.GenerateKey("ed-25519", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);

      var issuer = new JwtTokenService(sym, asym, timeProvider: clock);

      (JwtAlgorithm Alg, string WireName, int SigBytes, bool Asymmetric)[] classicSpecs =
      [
         (JwtAlgorithm.HS256, "HS256", 32, false),
         (JwtAlgorithm.HS384, "HS384", 48, false),
         (JwtAlgorithm.HS512, "HS512", 64, false),
         (JwtAlgorithm.RS256, "RS256", 256, true),
         (JwtAlgorithm.RS384, "RS384", 256, true),
         (JwtAlgorithm.RS512, "RS512", 256, true),
         (JwtAlgorithm.PS256, "PS256", 256, true),
         (JwtAlgorithm.PS384, "PS384", 256, true),
         (JwtAlgorithm.PS512, "PS512", 256, true),
         (JwtAlgorithm.ES256, "ES256", 64, true),
         (JwtAlgorithm.ES384, "ES384", 96, true),
         (JwtAlgorithm.ES512, "ES512", 132, true),
         (JwtAlgorithm.EdDSA, "EdDSA", 64, true)
      ];

      using var jwksVerifierKeys = new InMemoryAsymmetricTokenKeyProvider(clock);
      var jwks = issuer.ExportJwksJson();
      var imported = jwksVerifierKeys.ImportJwksJson(jwks.AsSpan());
      await Assert.That(imported.Failed).IsFalse();
      await Assert.That(imported.Success).IsEqualTo(5);

      var jwksVerifier = new JwtTokenService(sym, jwksVerifierKeys, timeProvider: clock);

      for (var i = 0; i < classicSpecs.Length; i++)
      {
         var spec = classicSpecs[i];
         var issued = issuer.Issue(new JwtIssueRequest
         {
            Algorithm = spec.Alg,
            Subject = $"sub-{spec.WireName}",
            Lifetime = TimeSpan.FromMinutes(10)
         });
         await Assert.That(issued.Failed).IsFalse();

         var token = issued.Success!;
         var firstDot = token.IndexOf('.');
         var lastDot = token.LastIndexOf('.');
         var headerJson = Encoding.UTF8.GetString(DecodeBase64Url(token[..firstDot]));
         await Assert.That(headerJson.Contains($"\"alg\":\"{spec.WireName}\"", StringComparison.Ordinal)).IsTrue();

         var okSigLen = StrictBase64Url.TryGetExactDecodedLength(token.Length - lastDot - 1, out var sigLen);
         await Assert.That(okSigLen).IsTrue();
         await Assert.That(sigLen).IsEqualTo(spec.SigBytes);

         var verified = jwksVerifier.Validate(token.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [spec.Alg] });
         await Assert.That(verified.Failed).IsFalse();
         await Assert.That(verified.Success!.Header.Algorithm).IsEqualTo(spec.Alg);

         var otherAlg = spec.Alg == JwtAlgorithm.HS256 ? JwtAlgorithm.ES256 : JwtAlgorithm.HS256;
         var rejected = jwksVerifier.Validate(token.AsSpan(), new JwtValidationOptions { AllowedAlgorithms = [otherAlg] });
         await Assert.That(rejected.Failed).IsTrue();
         await Assert.That(rejected.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedAlgorithm);
      }
   }

   private static byte[] DecodeBase64Url(string input)
   {
      StrictBase64Url.TryGetExactDecodedLength(input.Length, out var len);
      var output = new byte[len];
      StrictBase64Url.TryDecodeFromChars(input.AsSpan(), output, out _);
      return output;
   }

   private static string EncodeBase64Url(ReadOnlySpan<byte> bytes)
   {
      var chars = new char[StrictBase64Url.GetEncodedLength(bytes.Length)];
      var written = StrictBase64Url.EncodeToChars(bytes, chars);
      return new string(chars, 0, written);
   }

   private static string BuildHs256Jwt(byte[] key, string headerJson, string payloadJson)
   {
      var hB64 = EncodeBase64Url(Encoding.UTF8.GetBytes(headerJson));
      var pB64 = EncodeBase64Url(Encoding.UTF8.GetBytes(payloadJson));
      var signingInput = $"{hB64}.{pB64}";
      var mac = HMACSHA256.HashData(key, Encoding.ASCII.GetBytes(signingInput));
      return $"{signingInput}.{EncodeBase64Url(mac)}";
   }
}
