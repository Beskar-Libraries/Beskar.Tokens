using System.Text;
using System.Text.Json;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class RfcPasetoAndTimestampConformanceTests
{
   [Test]
   public async Task PasetoV3LocalMatchesOfficialStandardVectorsWithZeroNonceRandomNonceAndFooters()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2021, 1, 1, 0, 0, 0, TimeSpan.Zero));
      var key = Convert.FromHexString("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f");
      var zeroNonce = new byte[32];
      var randomNonce = Convert.FromHexString("26f7553354482a1d91d4784627854b8da6b8042a7966523c2b404e8dbbe7f7f2");
      var secretPayload = Encoding.UTF8.GetBytes("{\"data\":\"this is a secret message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}");
      var hiddenPayload = Encoding.UTF8.GetBytes("{\"data\":\"this is a hidden message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}");
      var footerV3 = Encoding.UTF8.GetBytes("{\"kid\":\"UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo\"}");

      const string vector3E1 =
         "v3.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADbfcIURX_0pVZVU1mAESUzrKZAsRm2EsD6yBoZYn6cpVZNzSJOhSDN-sRaWjfLU-yn9OJH1J_B8GKtOQ9gSQlb8yk9Iza7teRdkiR89ZFyvPPsVjjFiepFUVcMa-LP18zV77f_crJrVXWa5PDNRkCSeHfBBeg";
      const string vector3E2 =
         "v3.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADbfcIURX_0pVZVU1mAESUzrKZAqhWxBMDgyBoZYn6cpVZNzSJOhSDN-sRaWjfLU-yn9OJH1J_B8GKtOQ9gSQlb8yk9IzZfaZpReVpHlDSwfuygx1riVXYVs-UjcrG_apl9oz3jCVmmJbRuKn5ZfD8mHz2db0A";
      const string vector3E4 =
         "v3.local.JvdVM1RIKh2R1HhGJ4VLjaa4BCp5ZlI8K0BOjbvn9_LwY78vQnDait-Q-sjhF88dG2B0X-4P3EcxGHn8wzPbTrqObHhyoKpjy3cwZQzLdiwRsdEK5SDvl02_HjWKJW2oqGMOQJlBZa_gOpVj4gv0M9lV6Pwjp8JS_MmaZaTA1LLTULXybOBZ2S4xMbYqYmDRhh3IgEk";
      const string vector3E5 =
         "v3.local.JvdVM1RIKh2R1HhGJ4VLjaa4BCp5ZlI8K0BOjbvn9_LwY78vQnDait-Q-sjhF88dG2B0ROIIykcrGHn8wzPbTrqObHhyoKpjy3cwZQzLdiwRsdEK5SDvl02_HjWKJW2oqGMOQJlkYSIbXOgVuIQL65UMdW9WcjOpmqvjqD40NNzed-XPqn1T3w-bJvitYpUJL_rmihc.eyJraWQiOiJVYmtLOFk2aXY0R1poRnA2VHgzSVdMV0xmTlhTRXZKY2RUM3pkUjY1WVp4byJ9";
      const string vector3E6 =
         "v3.local.JvdVM1RIKh2R1HhGJ4VLjaa4BCp5ZlI8K0BOjbvn9_LwY78vQnDait-Q-sjhF88dG2B0X-4P3EcxGHn8wzPbTrqObHhyoKpjy3cwZQzLdiwRsdEK5SDvl02_HjWKJW2oqGMOQJmSeEMphEWHiwtDKJftg41O1F8Hat-8kQ82ZIAMFqkx9q5VkWlxZke9ZzMBbb3Znfo.eyJraWQiOiJVYmtLOFk2aXY0R1poRnA2VHgzSVdMV0xmTlhTRXZKY2RUM3pkUjY1WVp4byJ9";

      await Assert.That(PasetoTokenService.EncryptV3LocalRaw(key, zeroNonce, secretPayload, [], []))
         .IsEqualTo(vector3E1);
      await Assert.That(PasetoTokenService.EncryptV3LocalRaw(key, zeroNonce, hiddenPayload, [], []))
         .IsEqualTo(vector3E2);
      await Assert.That(PasetoTokenService.EncryptV3LocalRaw(key, randomNonce, hiddenPayload, [], []))
         .IsEqualTo(vector3E4);
      await Assert.That(PasetoTokenService.EncryptV3LocalRaw(key, randomNonce, secretPayload, footerV3, []))
         .IsEqualTo(vector3E5);
      await Assert.That(PasetoTokenService.EncryptV3LocalRaw(key, randomNonce, hiddenPayload, footerV3, []))
         .IsEqualTo(vector3E6);

      using var sym = new InMemorySymmetricTokenKeyProvider("UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo", key, clock);
      var service = new PasetoTokenService(sym, timeProvider: clock);

      var dec1 = service.Validate(vector3E1.AsSpan());
      var dec2 = service.Validate(vector3E2.AsSpan());
      var dec4 = service.Validate(vector3E4.AsSpan());
      var dec5 = service.Validate(vector3E5.AsSpan());
      var dec6 = service.Validate(vector3E6.AsSpan());

      await Assert.That(dec1.Failed).IsFalse();
      await Assert.That(dec1.Success!.CustomClaims.Single(static c => c.Name == "data").Value).IsEqualTo("this is a secret message");
      await Assert.That(dec2.Failed).IsFalse();
      await Assert.That(dec2.Success!.CustomClaims.Single(static c => c.Name == "data").Value).IsEqualTo("this is a hidden message");
      await Assert.That(dec4.Failed).IsFalse();
      await Assert.That(dec4.Success!.CustomClaims.Single(static c => c.Name == "data").Value).IsEqualTo("this is a hidden message");
      await Assert.That(dec5.Failed).IsFalse();
      await Assert.That(dec5.Success!.VerifiedKeyId).IsEqualTo("UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo");
      await Assert.That(dec5.Success.Footer).IsEqualTo("{\"kid\":\"UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo\"}");
      await Assert.That(dec6.Failed).IsFalse();
      await Assert.That(dec6.Success!.CustomClaims.Single(static c => c.Name == "data").Value).IsEqualTo("this is a hidden message");
   }

   [Test]
   public async Task PasetoV4LocalMatchesOfficialStandardVectorsWithZeroNonceRandomNonceAndFooters()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2021, 1, 1, 0, 0, 0, TimeSpan.Zero));
      var key = Convert.FromHexString("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f");
      var zeroNonce = new byte[32];
      var randomNonce = Convert.FromHexString("df654812bac492663825520ba2f6e67cf5ca5bdc13d4e7507a98cc4c2fcc3ad8");
      var secretPayload = Encoding.UTF8.GetBytes("{\"data\":\"this is a secret message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}");
      var hiddenPayload = Encoding.UTF8.GetBytes("{\"data\":\"this is a hidden message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}");
      var footerV4 = Encoding.UTF8.GetBytes("{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}");

      const string vector4E1 =
         "v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAr68PS4AXe7If_ZgesdkUMvSwscFlAl1pk5HC0e8kApeaqMfGo_7OpBnwJOAbY9V7WU6abu74MmcUE8YWAiaArVI8XJ5hOb_4v9RmDkneN0S92dx0OW4pgy7omxgf3S8c3LlQg";
      const string vector4E2 =
         "v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAr68PS4AXe7If_ZgesdkUMvS2csCgglvpk5HC0e8kApeaqMfGo_7OpBnwJOAbY9V7WU6abu74MmcUE8YWAiaArVI8XIemu9chy3WVKvRBfg6t8wwYHK0ArLxxfZP73W_vfwt5A";
      const string vector4E4 =
         "v4.local.32VIErrEkmY4JVILovbmfPXKW9wT1OdQepjMTC_MOtjA4kiqw7_tcaOM5GNEcnTxl60WiA8rd3wgFSNb_UdJPXjpzm0KW9ojM5f4O2mRvE2IcweP-PRdoHjd5-RHCiExR1IK6t4gt6TiLm55vIH8c_lGxxZpE3AWlH4WTR0v45nsWoU3gQ";
      const string vector4E5 =
         "v4.local.32VIErrEkmY4JVILovbmfPXKW9wT1OdQepjMTC_MOtjA4kiqw7_tcaOM5GNEcnTxl60WkwMsYXw6FSNb_UdJPXjpzm0KW9ojM5f4O2mRvE2IcweP-PRdoHjd5-RHCiExR1IK6t4x-RMNXtQNbz7FvFZ_G-lFpk5RG3EOrwDL6CgDqcerSQ.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";
      const string vector4E6 =
         "v4.local.32VIErrEkmY4JVILovbmfPXKW9wT1OdQepjMTC_MOtjA4kiqw7_tcaOM5GNEcnTxl60WiA8rd3wgFSNb_UdJPXjpzm0KW9ojM5f4O2mRvE2IcweP-PRdoHjd5-RHCiExR1IK6t6pWSA5HX2wjb3P-xLQg5K5feUCX4P2fpVK3ZLWFbMSxQ.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";

      await Assert.That(PasetoTokenService.EncryptV4LocalRaw(key, zeroNonce, secretPayload, [], []))
         .IsEqualTo(vector4E1);
      await Assert.That(PasetoTokenService.EncryptV4LocalRaw(key, zeroNonce, hiddenPayload, [], []))
         .IsEqualTo(vector4E2);
      await Assert.That(PasetoTokenService.EncryptV4LocalRaw(key, randomNonce, hiddenPayload, [], []))
         .IsEqualTo(vector4E4);
      await Assert.That(PasetoTokenService.EncryptV4LocalRaw(key, randomNonce, secretPayload, footerV4, []))
         .IsEqualTo(vector4E5);
      await Assert.That(PasetoTokenService.EncryptV4LocalRaw(key, randomNonce, hiddenPayload, footerV4, []))
         .IsEqualTo(vector4E6);

      using var sym = new InMemorySymmetricTokenKeyProvider("zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN", key, clock);
      var service = new PasetoTokenService(sym, timeProvider: clock);

      var dec1 = service.Validate(vector4E1.AsSpan());
      var dec2 = service.Validate(vector4E2.AsSpan());
      var dec4 = service.Validate(vector4E4.AsSpan());
      var dec5 = service.Validate(vector4E5.AsSpan());
      var dec6 = service.Validate(vector4E6.AsSpan());

      await Assert.That(dec1.Failed).IsFalse();
      await Assert.That(dec2.Failed).IsFalse();
      await Assert.That(dec4.Failed).IsFalse();
      await Assert.That(dec5.Failed).IsFalse();
      await Assert.That(dec5.Success!.VerifiedKeyId).IsEqualTo("zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN");
      await Assert.That(dec5.Success.Footer).IsEqualTo("{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}");
      await Assert.That(dec6.Failed).IsFalse();
      await Assert.That(dec6.Success!.CustomClaims.Single(static c => c.Name == "data").Value).IsEqualTo("this is a hidden message");

      var assertionBytes = Encoding.UTF8.GetBytes("{\"test-vector\":\"4-E-implicit\"}");
      var withAssertion = PasetoTokenService.EncryptV4LocalRaw(key, randomNonce, secretPayload, footerV4, assertionBytes);
      var okAssertion = service.Validate(withAssertion.AsSpan(), new PasetoValidationOptions { ImplicitAssertion = assertionBytes });
      var missingAssertion = service.Validate(withAssertion.AsSpan());
      var wrongAssertion = service.Validate(
         withAssertion.AsSpan(),
         new PasetoValidationOptions { ImplicitAssertion = Encoding.UTF8.GetBytes("{\"test-vector\":\"wrong\"}") });

      await Assert.That(okAssertion.Failed).IsFalse();
      await Assert.That(missingAssertion.Failed).IsTrue();
      await Assert.That(missingAssertion.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);
      await Assert.That(wrongAssertion.Failed).IsTrue();
      await Assert.That(wrongAssertion.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);
   }

   [Test]
   public async Task PasetoV3PublicAndV4PublicMatchOfficialStandardVectorsWithFootersAndImplicitAssertions()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2021, 1, 1, 0, 0, 0, TimeSpan.Zero));

      const string v3PubPem = """
         -----BEGIN PUBLIC KEY-----
         MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE+8t8ae4cYFeb56M0E0h42cXFvz
         XVUtq2PAFAOX7RTO9jfXcgklxEaZ6jDnKHTHL7fJIHKwfCnCnntB1NtxO/
         f7OArxLPIQX540lHf4HAJtPBI0iM9Oolo6zcuDWpMUdy
         -----END PUBLIC KEY-----
         """;

      const string vector3S1 =
         "v3.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9qqEwwrKHKi5lJ7b9MBKc0G4MGZy0ptUiMv3lAUAaz-JY_zjoqBSIxMxhfAoeNYiSyvfUErj76KOPWm1OeNnBPkTSespeSXDGaDfxeIrl3bRrPEIy7tLwLAIsRzsXkfph";
      const string vector3S2 =
         "v3.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9ZWrbGZ6L0MDK72skosUaS0Dz7wJ_2bMcM6tOxFuCasO9GhwHrvvchqgXQNLQQyWzGC2wkr-VKII71AvkLpC8tJOrzJV1cap9NRwoFzbcXjzMZyxQ0wkshxZxx8ImmNWP.eyJraWQiOiJkWWtJU3lseFFlZWNFY0hFTGZ6Rjg4VVpyd2JMb2xOaUNkcHpVSEd3OVVxbiJ9";
      const string vector3S3 =
         "v3.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ94SjWIbjmS7715GjLSnHnpJrC9Z-cnwK45dmvnVvCRQDCCKAXaKEopTajX0DKYx1Xqr6gcTdfqscLCAbiB4eOW9jlt-oNqdG8TjsYEi6aloBfTzF1DXff_45tFlnBukEX.eyJraWQiOiJkWWtJU3lseFFlZWNFY0hFTGZ6Rjg4VVpyd2JMb2xOaUNkcHpVSEd3OVVxbiJ9";

      const string vector4S1 =
         "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9bg_XBBzds8lTZShVlwwKSgeKpLT3yukTw6JUz3W4h_ExsQV-P0V54zemZDcAxFaSeef1QlXEFtkqxT1ciiQEDA";
      const string vector4S2 =
         "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9v3Jt8mx_TdM2ceTGoqwrh4yDFn0XsHvvV_D0DtwQxVrJEBMl0F2caAdgnpKlt4p7xBnx1HcO-SPo8FPp214HDw.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";
      const string vector4S3 =
         "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9NPWciuD3d0o5eXJXG5pJy-DiVEoyPYWs1YSTwWHNJq6DZD3je5gf-0M4JR9ipdUSJbIovzmBECeaWmaqcaP0DQ.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";

      var v4Seed = Convert.FromHexString("b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a3774");

      using var asym = new InMemoryAsymmetricTokenKeyProvider(clock);
      asym.ImportEcdsaPem("dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn", v3PubPem.AsSpan(), makeActive: false);
      asym.ImportEd25519Seed("zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN", v4Seed, makeActive: true);

      var payloadBytes = Encoding.UTF8.GetBytes("{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}");
      var v4FooterBytes = Encoding.UTF8.GetBytes("{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}");
      var v4Assertion3 = Encoding.UTF8.GetBytes("{\"test-vector\":\"4-S-3\"}");

      var pae4S2 = new byte[PasetoPae.ComputeLength("v4.public."u8, payloadBytes, v4FooterBytes, [])];
      PasetoPae.Encode(pae4S2, "v4.public."u8, payloadBytes, v4FooterBytes, []);
      var sig4S2 = new byte[64];
      var sign4S2 = asym.TrySignPasetoV4Public(pae4S2, sig4S2, out _, "zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN");
      await Assert.That(sign4S2.Failed).IsFalse();
      await Assert.That(PasetoTokenService.AssemblePasetoToken("v4.public.", payloadBytes, sig4S2, v4FooterBytes))
         .IsEqualTo(vector4S2);

      var pae4S3 = new byte[PasetoPae.ComputeLength("v4.public."u8, payloadBytes, v4FooterBytes, v4Assertion3)];
      PasetoPae.Encode(pae4S3, "v4.public."u8, payloadBytes, v4FooterBytes, v4Assertion3);
      var sig4S3 = new byte[64];
      var sign4S3 = asym.TrySignPasetoV4Public(pae4S3, sig4S3, out _, "zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN");
      await Assert.That(sign4S3.Failed).IsFalse();
      await Assert.That(PasetoTokenService.AssemblePasetoToken("v4.public.", payloadBytes, sig4S3, v4FooterBytes))
         .IsEqualTo(vector4S3);

      var service = new PasetoTokenService(asymmetricKeyProvider: asym, timeProvider: clock);

      var res3S1 = service.Validate(vector3S1.AsSpan());
      var res3S2 = service.Validate(vector3S2.AsSpan());
      var res3S3 = service.Validate(
         vector3S3.AsSpan(),
         new PasetoValidationOptions { ImplicitAssertion = Encoding.UTF8.GetBytes("{\"test-vector\":\"3-S-3\"}") });
      var res3S3NoAssertion = service.Validate(vector3S3.AsSpan());

      var res4S1 = service.Validate(vector4S1.AsSpan());
      var res4S2 = service.Validate(vector4S2.AsSpan());
      var res4S3 = service.Validate(
         vector4S3.AsSpan(),
         new PasetoValidationOptions { ImplicitAssertion = v4Assertion3 });
      var res4S3WrongAssertion = service.Validate(
         vector4S3.AsSpan(),
         new PasetoValidationOptions { ImplicitAssertion = Encoding.UTF8.GetBytes("{\"test-vector\":\"4-S-2\"}") });

      await Assert.That(res3S1.Failed).IsFalse();
      await Assert.That(res3S2.Failed).IsFalse();
      await Assert.That(res3S2.Success!.VerifiedKeyId).IsEqualTo("dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn");
      await Assert.That(res3S3.Failed).IsFalse();
      await Assert.That(res3S3NoAssertion.Failed).IsTrue();
      await Assert.That(res3S3NoAssertion.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);

      await Assert.That(res4S1.Failed).IsFalse();
      await Assert.That(res4S2.Failed).IsFalse();
      await Assert.That(res4S2.Success!.VerifiedKeyId).IsEqualTo("zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN");
      await Assert.That(res4S3.Failed).IsFalse();
      await Assert.That(res4S3WrongAssertion.Failed).IsTrue();
      await Assert.That(res4S3WrongAssertion.Error.Code).IsEqualTo(TokenErrorCode.InvalidSignature);
   }

   [Test]
   public async Task PasetoPaeMatchesSpecificationByteLayoutAndPreventsConcatenationCollisions()
   {
      var empty4 = new byte[PasetoPae.ComputeLength([], [], [], [])];
      PasetoPae.Encode(empty4, [], [], [], []);
      await Assert.That(empty4.Length).IsEqualTo(40);
      await Assert.That(Convert.ToHexStringLower(empty4))
         .IsEqualTo("04000000000000000000000000000000000000000000000000000000000000000000000000000000");

      var paeA = new byte[PasetoPae.ComputeLength("v4.public."u8, "a"u8, "bc"u8, [])];
      PasetoPae.Encode(paeA, "v4.public."u8, "a"u8, "bc"u8, []);
      var paeB = new byte[PasetoPae.ComputeLength("v4.public."u8, "ab"u8, "c"u8, [])];
      PasetoPae.Encode(paeB, "v4.public."u8, "ab"u8, "c"u8, []);

      await Assert.That(paeA.Length).IsEqualTo(paeB.Length);
      await Assert.That(paeA.SequenceEqual(paeB)).IsFalse();

      var pae5 = new byte[PasetoPae.ComputeLength("pk"u8, "v3.public."u8, "msg"u8, "ftr"u8, "imp"u8)];
      PasetoPae.Encode(pae5, "pk"u8, "v3.public."u8, "msg"u8, "ftr"u8, "imp"u8);

      var expected5 =
         "0500000000000000" +
         "0200000000000000706b" +
         "0a0000000000000076332e7075626c69632e" +
         "03000000000000006d7367" +
         "0300000000000000667472" +
         "0300000000000000696d70";
      await Assert.That(Convert.ToHexStringLower(pae5)).IsEqualTo(expected5);
   }

   [Test]
   public async Task PasetoRejectsSpecViolatingVersionsPurposesFootersTruncationsAndNonCanonicalBase64Url()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var key = Convert.FromHexString("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f");
      using var sym = new InMemorySymmetricTokenKeyProvider("k1", key, clock);
      using var asym = new InMemoryAsymmetricTokenKeyProvider(clock);
      asym.GenerateKey("ed1", AsymmetricKeyAlgorithm.Ed25519, makeActive: true);
      var service = new PasetoTokenService(sym, asym, timeProvider: clock);

      var issued = service.Issue(new PasetoIssueRequest
      {
         Version = PasetoVersion.V4,
         Purpose = PasetoPurpose.Local,
         Subject = "alice",
         Lifetime = TimeSpan.FromMinutes(10)
      }).Success!;

      string[] malformedTokens =
      [
         string.Empty,
         "v1.local.AAAA",
         "v2.public.AAAA",
         "v5.local.AAAA",
         "v4.secret.AAAA",
         "v4.local.",
         "v4.local.AAAA",
         issued + ".",
         issued + ".AAAA.BBBB",
         issued.Replace("v4.local.", "v3.local.", StringComparison.Ordinal),
         issued + "="
      ];

      for (var i = 0; i < malformedTokens.Length; i++)
      {
         var res = service.Validate(malformedTokens[i].AsSpan());
         await Assert.That(res.Failed).IsTrue();
      }

      var wrongVersionPolicy = service.Validate(
         issued.AsSpan(),
         new PasetoValidationOptions { AllowedVersions = [PasetoVersion.V3] });
      await Assert.That(wrongVersionPolicy.Failed).IsTrue();
      await Assert.That(wrongVersionPolicy.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedVersion);

      var wrongPurposePolicy = service.Validate(
         issued.AsSpan(),
         new PasetoValidationOptions { AllowedPurposes = [PasetoPurpose.Public] });
      await Assert.That(wrongPurposePolicy.Failed).IsTrue();
      await Assert.That(wrongPurposePolicy.Error.Code).IsEqualTo(TokenErrorCode.UnsupportedVersion);

      var tinyFooterCap = service.Validate(
         issued.AsSpan(),
         new PasetoValidationOptions { MaxFooterBytes = 4 });
      await Assert.That(tinyFooterCap.Failed).IsTrue();
      await Assert.That(tinyFooterCap.Error.Code).IsEqualTo(TokenErrorCode.InvalidFooter);
   }

   [Test]
   public async Task PasetoRfc3339TimestampParserAcceptsAllValidFormsAndRejectsAllGrammarViolations()
   {
      (string Raw, DateTimeOffset ExpectedUtc)[] validVectors =
      [
         ("2026-01-01T00:00:00Z", new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero)),
         ("2026-01-01t00:00:00z", new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero)),
         ("2026-01-01T02:30:00+02:30", new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero)),
         ("2025-12-31T16:00:00-08:00", new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero)),
         ("2026-01-01T00:00:00-00:00", new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero)),
         ("2026-01-01T00:00:00.5Z", new DateTimeOffset(2026, 1, 1, 0, 0, 0, 500, TimeSpan.Zero)),
         ("2026-01-01T00:00:00.1234567Z", new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero).AddTicks(1_234_567)),
         ("2024-02-29T23:59:59Z", new DateTimeOffset(2024, 2, 29, 23, 59, 59, TimeSpan.Zero))
      ];

      for (var i = 0; i < validVectors.Length; i++)
      {
         var parsedOk = TryParseRfc3339JsonValue($"\"{validVectors[i].Raw}\"", out var actualUtc);
         await Assert.That(parsedOk).IsTrue();
         await Assert.That(actualUtc).IsEqualTo(validVectors[i].ExpectedUtc);
      }

      string[] invalidJsonValues =
      [
         "1767225600",
         "\"\"",
         "\"2025-02-29T00:00:00Z\"",
         "\"2026-00-01T00:00:00Z\"",
         "\"2026-13-01T00:00:00Z\"",
         "\"2026-04-31T00:00:00Z\"",
         "\"2026-01-01T24:00:00Z\"",
         "\"2026-01-01T00:60:00Z\"",
         "\"2026-01-01T00:00:61Z\"",
         "\"2026-01-01 00:00:00Z\"",
         "\"2026-01-01T00:00:00\"",
         "\"2026-01-01T00:00Z\"",
         "\"2026-01-01T00:00:00.Z\"",
         "\"2026-01-01T00:00:00.1234567890Z\"",
         "\"2026-01-01T00:00:00+0000\"",
         "\"2026-01-01T00:00:00+24:00\"",
         "\"2026-01-01T00:00:00+00:60\"",
         "\" 2026-01-01T00:00:00Z\"",
         "\"2026-01-01T00:00:00Z \"",
         "\"2026/01/01T00:00:00Z\""
      ];

      for (var i = 0; i < invalidJsonValues.Length; i++)
      {
         var parsedOk = TryParseRfc3339JsonValue(invalidJsonValues[i], out _);
         await Assert.That(parsedOk).IsFalse();
      }
   }

   private static bool TryParseRfc3339JsonValue(string jsonScalar, out DateTimeOffset timestampUtc)
   {
      var bytes = Encoding.UTF8.GetBytes(jsonScalar);
      var reader = new Utf8JsonReader(bytes);

      if (!reader.Read())
      {
         timestampUtc = default;
         return false;
      }

      return StrictJsonClaimsCodec.TryParsePasetoRfc3339(ref reader, out timestampUtc);
   }
}
