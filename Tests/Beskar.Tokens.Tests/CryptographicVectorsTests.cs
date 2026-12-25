using System.Text;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Mfa;
using Beskar.Tokens.Paseto;
using Beskar.Tokens.Stores;
using Beskar.Tokens.Tests.Fixtures;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class CryptographicVectorsTests
{
   [Test]
   public async Task Blake2bMatchesOfficialRfc7693Vectors()
   {
      var digest = new byte[64];

      Blake2b.ComputeHash([], "abc"u8, digest);
      await Assert.That(Convert.ToHexString(digest).ToLowerInvariant())
         .IsEqualTo("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");

      Blake2b.ComputeHash([], [], digest);
      await Assert.That(Convert.ToHexString(digest).ToLowerInvariant())
         .IsEqualTo("786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");
   }

   [Test]
   public async Task HChaCha20MatchesDraftIrtfCfrgXChaChaVector()
   {
      var key = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
      var nonce = Convert.FromHexString("000000090000004a0000000031415927");
      var subkey = new byte[32];

      XChaCha20.HChaCha20(key, nonce, subkey);

      await Assert.That(Convert.ToHexString(subkey).ToLowerInvariant())
         .IsEqualTo("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
   }

   [Test]
   public async Task Ed25519MatchesOfficialRfc8032TestVectorsAndRejectsMalleableAndSmallOrderKeys()
   {
      var provider = Ed25519Provider.Instance;
      var pub = new byte[32];
      var sig = new byte[64];

      var seed1 = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
      var expectedPub1 = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
      var expectedSig1 = Convert.FromHexString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

      provider.DerivePublicKey(seed1, pub);
      await Assert.That(pub.SequenceEqual(expectedPub1)).IsTrue();

      provider.Sign(seed1, pub, [], sig);
      await Assert.That(sig.SequenceEqual(expectedSig1)).IsTrue();
      await Assert.That(provider.Verify(pub, [], sig)).IsTrue();

      var seed2 = Convert.FromHexString("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
      var expectedPub2 = Convert.FromHexString("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
      var msg2 = Convert.FromHexString("72");
      var expectedSig2 = Convert.FromHexString("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");

      provider.DerivePublicKey(seed2, pub);
      await Assert.That(pub.SequenceEqual(expectedPub2)).IsTrue();
      provider.Sign(seed2, pub, msg2, sig);
      await Assert.That(sig.SequenceEqual(expectedSig2)).IsTrue();
      await Assert.That(provider.Verify(pub, msg2, sig)).IsTrue();

      var seed3 = Convert.FromHexString("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
      var expectedPub3 = Convert.FromHexString("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
      var msg3 = Convert.FromHexString("af82");
      var expectedSig3 = Convert.FromHexString("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");

      provider.DerivePublicKey(seed3, pub);
      await Assert.That(pub.SequenceEqual(expectedPub3)).IsTrue();
      provider.Sign(seed3, pub, msg3, sig);
      await Assert.That(sig.SequenceEqual(expectedSig3)).IsTrue();
      await Assert.That(provider.Verify(pub, msg3, sig)).IsTrue();

      var malleableSig = sig.ToArray();
      malleableSig[63] |= 0x20;
      await Assert.That(provider.Verify(pub, msg3, malleableSig)).IsFalse();

      var identityPub = new byte[32];
      identityPub[0] = 0x01;
      await Assert.That(provider.Verify(identityPub, msg3, sig)).IsFalse();
   }

   [Test]
   public async Task PasetoV3LocalAndV4LocalMatchOfficialStandardVectorsByteForByte()
   {
      var key = Convert.FromHexString("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f");
      var nonce = new byte[32];
      var payload = Encoding.UTF8.GetBytes("{\"data\":\"this is a secret message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}");

      const string expectedV3 = "v3.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADbfcIURX_0pVZVU1mAESUzrKZAsRm2EsD6yBoZYn6cpVZNzSJOhSDN-sRaWjfLU-yn9OJH1J_B8GKtOQ9gSQlb8yk9Iza7teRdkiR89ZFyvPPsVjjFiepFUVcMa-LP18zV77f_crJrVXWa5PDNRkCSeHfBBeg";
      const string expectedV4 = "v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAr68PS4AXe7If_ZgesdkUMvSwscFlAl1pk5HC0e8kApeaqMfGo_7OpBnwJOAbY9V7WU6abu74MmcUE8YWAiaArVI8XJ5hOb_4v9RmDkneN0S92dx0OW4pgy7omxgf3S8c3LlQg";

      var actualV3 = PasetoTokenService.EncryptV3LocalRaw(key, nonce, payload, [], []);
      var actualV4 = PasetoTokenService.EncryptV4LocalRaw(key, nonce, payload, [], []);

      await Assert.That(actualV3).IsEqualTo(expectedV3);
      await Assert.That(actualV4).IsEqualTo(expectedV4);

      var clock = new DeterministicTestClock(new DateTimeOffset(2021, 1, 1, 0, 0, 0, TimeSpan.Zero));
      using var sym = new InMemorySymmetricTokenKeyProvider("vec", key, clock);
      var svc = new PasetoTokenService(sym, timeProvider: clock);

      var decV3 = svc.Validate(expectedV3.AsSpan());
      await Assert.That(decV3.Failed).IsFalse();
      await Assert.That(decV3.Success!.Version).IsEqualTo(PasetoVersion.V3);
      await Assert.That(decV3.Success.CustomClaims.Single(static c => c.Name == "data").Value).IsEqualTo("this is a secret message");

      var decV4 = svc.Validate(expectedV4.AsSpan());
      await Assert.That(decV4.Failed).IsFalse();
      await Assert.That(decV4.Success!.Version).IsEqualTo(PasetoVersion.V4);
      await Assert.That(decV4.Success.CustomClaims.Single(static c => c.Name == "data").Value).IsEqualTo("this is a secret message");
   }

   [Test]
   public async Task PasetoV3PublicAndV4PublicMatchOfficialStandardVectors()
   {
      var clock = new DeterministicTestClock(new DateTimeOffset(2021, 1, 1, 0, 0, 0, TimeSpan.Zero));

      const string v3PubPem = """
         -----BEGIN PUBLIC KEY-----
         MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE+8t8ae4cYFeb56M0E0h42cXFvz
         XVUtq2PAFAOX7RTO9jfXcgklxEaZ6jDnKHTHL7fJIHKwfCnCnntB1NtxO/
         f7OArxLPIQX540lHf4HAJtPBI0iM9Oolo6zcuDWpMUdy
         -----END PUBLIC KEY-----
         """;

      const string officialV3PublicToken = "v3.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9qqEwwrKHKi5lJ7b9MBKc0G4MGZy0ptUiMv3lAUAaz-JY_zjoqBSIxMxhfAoeNYiSyvfUErj76KOPWm1OeNnBPkTSespeSXDGaDfxeIrl3bRrPEIy7tLwLAIsRzsXkfph";

      using var asym = new InMemoryAsymmetricTokenKeyProvider(clock);
      asym.ImportEcdsaPem("v3-vec", v3PubPem.AsSpan(), makeActive: false);

      var v4Seed = Convert.FromHexString("b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a3774");
      var expectedV4Pub = Convert.FromHexString("1eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2");
      var v4Info = asym.ImportEd25519Seed("v4-vec", v4Seed, makeActive: true);
      await Assert.That(v4Info.PublicKeyBytes.AsSpan().SequenceEqual(expectedV4Pub)).IsTrue();

      const string officialV4PublicToken = "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9bg_XBBzds8lTZShVlwwKSgeKpLT3yukTw6JUz3W4h_ExsQV-P0V54zemZDcAxFaSeef1QlXEFtkqxT1ciiQEDA";

      var v4Payload = Encoding.UTF8.GetBytes("{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}");
      var paeLen = PasetoPae.ComputeLength("v4.public."u8, v4Payload, [], []);
      var pae = new byte[paeLen];
      PasetoPae.Encode(pae, "v4.public."u8, v4Payload, [], []);
      var sig64 = new byte[64];
      var signRes = asym.TrySignPasetoV4Public(pae, sig64, out var sigLen, "v4-vec");
      await Assert.That(signRes.Failed).IsFalse();
      await Assert.That(sigLen).IsEqualTo(64);
      var assembledV4 = PasetoTokenService.AssemblePasetoToken("v4.public.", v4Payload, sig64, []);
      await Assert.That(assembledV4).IsEqualTo(officialV4PublicToken);

      var svc = new PasetoTokenService(asymmetricKeyProvider: asym, timeProvider: clock);
      var v3Res = svc.Validate(officialV3PublicToken.AsSpan());
      await Assert.That(v3Res.Failed).IsFalse();
      await Assert.That(v3Res.Success!.Version).IsEqualTo(PasetoVersion.V3);
      await Assert.That(v3Res.Success.Purpose).IsEqualTo(PasetoPurpose.Public);

      var v4Res = svc.Validate(officialV4PublicToken.AsSpan());
      await Assert.That(v4Res.Failed).IsFalse();
      await Assert.That(v4Res.Success!.Version).IsEqualTo(PasetoVersion.V4);
      await Assert.That(v4Res.Success.Purpose).IsEqualTo(PasetoPurpose.Public);
   }

   [Test]
   public async Task HotpAndTotpMatchOfficialRfc4226AndRfc6238TestVectors()
   {
      var totp = new TotpService();
      var secretSha1 = Encoding.ASCII.GetBytes("12345678901234567890");
      var secretSha256 = Encoding.ASCII.GetBytes("12345678901234567890123456789012");
      var secretSha512 = Encoding.ASCII.GetBytes("1234567890123456789012345678901234567890123456789012345678901234");

      string[] hotpExpected =
      [
         "755224", "287082", "359152", "969429", "338314",
         "254676", "287922", "162583", "399871", "520489"
      ];

      var buf6 = new char[6];

      for (var counter = 0; counter < hotpExpected.Length; counter++)
      {
         await Assert.That(totp.TryComputeHotp(secretSha1, counter, buf6, out var written)).IsTrue();
         await Assert.That(written).IsEqualTo(6);
         await Assert.That(new string(buf6)).IsEqualTo(hotpExpected[counter]);
      }

      (long UnixTime, string Sha1, string Sha256, string Sha512)[] rfc6238 =
      [
         (59L, "94287082", "46119246", "90693936"),
         (1111111109L, "07081804", "68084774", "25091201"),
         (1111111111L, "14050471", "67062674", "99943326"),
         (1234567890L, "89005924", "91819424", "93441116"),
         (2000000000L, "69279037", "90698825", "38618901"),
         (20000000000L, "65353130", "77737706", "47863826")
      ];

      var optSha1 = new TotpOptions { Digits = 8, PeriodSeconds = 30, Algorithm = TotpHashAlgorithm.Sha1 };
      var optSha256 = new TotpOptions { Digits = 8, PeriodSeconds = 30, Algorithm = TotpHashAlgorithm.Sha256 };
      var optSha512 = new TotpOptions { Digits = 8, PeriodSeconds = 30, Algorithm = TotpHashAlgorithm.Sha512 };
      var buf8 = new char[8];

      for (var i = 0; i < rfc6238.Length; i++)
      {
         var ts = DateTimeOffset.FromUnixTimeSeconds(rfc6238[i].UnixTime);

         await Assert.That(totp.TryComputeTotp(secretSha1, buf8, out _, ts, optSha1)).IsTrue();
         await Assert.That(new string(buf8)).IsEqualTo(rfc6238[i].Sha1);

         await Assert.That(totp.TryComputeTotp(secretSha256, buf8, out _, ts, optSha256)).IsTrue();
         await Assert.That(new string(buf8)).IsEqualTo(rfc6238[i].Sha256);

         await Assert.That(totp.TryComputeTotp(secretSha512, buf8, out _, ts, optSha512)).IsTrue();
         await Assert.That(new string(buf8)).IsEqualTo(rfc6238[i].Sha512);
      }
   }

   [Test]
   public async Task Base32CodecMatchesRfc4648VectorsAndRejectsInvalidInput()
   {
      (string Plain, string Encoded)[] vectors =
      [
         (string.Empty, string.Empty),
         ("f", "MY"),
         ("fo", "MZXQ"),
         ("foo", "MZXW6"),
         ("foob", "MZXW6YQ"),
         ("fooba", "MZXW6YTB"),
         ("foobar", "MZXW6YTBOI")
      ];

      var decoded = new byte[32];

      for (var i = 0; i < vectors.Length; i++)
      {
         var bytes = Encoding.ASCII.GetBytes(vectors[i].Plain);
         await Assert.That(Base32Codec.Encode(bytes)).IsEqualTo(vectors[i].Encoded);
         await Assert.That(Base32Codec.TryDecode(vectors[i].Encoded.AsSpan(), decoded, out var len)).IsTrue();
         await Assert.That(Encoding.ASCII.GetString(decoded, 0, len)).IsEqualTo(vectors[i].Plain);
      }

      await Assert.That(Base32Codec.TryDecode("mzxw-6ytb oi======".AsSpan(), decoded, out var sepLen, allowSeparators: true)).IsTrue();
      await Assert.That(Encoding.ASCII.GetString(decoded, 0, sepLen)).IsEqualTo("foobar");
      await Assert.That(Base32Codec.TryDecode("mzxw-6ytb oi==".AsSpan(), decoded, out _, allowSeparators: true)).IsFalse();
      await Assert.That(Base32Codec.TryDecode("====".AsSpan(), decoded, out _)).IsFalse();
      await Assert.That(Base32Codec.TryDecode("MY=".AsSpan(), decoded, out _)).IsFalse();
      await Assert.That(Base32Codec.TryDecode("MZXW6Y18".AsSpan(), decoded, out _)).IsFalse();
   }

   [Test]
   public async Task Ed25519RejectsAllSmallOrderPointsNonCanonicalEncodingsAndHandlesLargeMessages()
   {
      var seed = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
      var pub = new byte[32];
      Ed25519Provider.Instance.DerivePublicKey(seed, pub);

      var largeMessage = new byte[1023];

      for (var i = 0; i < largeMessage.Length; i++)
      {
         largeMessage[i] = (byte)(i & 0xFF);
      }

      var sig = new byte[64];
      Ed25519Provider.Instance.Sign(seed, pub, largeMessage, sig);
      await Assert.That(Ed25519Provider.Instance.Verify(pub, largeMessage, sig)).IsTrue();

      largeMessage[511] ^= 0x01;
      await Assert.That(Ed25519Provider.Instance.Verify(pub, largeMessage, sig)).IsFalse();
      largeMessage[511] ^= 0x01;

      string[] smallOrderPublicKeysHex =
      [
         "0000000000000000000000000000000000000000000000000000000000000000",
         "0100000000000000000000000000000000000000000000000000000000000000",
         "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
         "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
         "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
         "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
         "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
         "0100000000000000000000000000000000000000000000000000000000000080"
      ];

      for (var i = 0; i < smallOrderPublicKeysHex.Length; i++)
      {
         var torsionPk = Convert.FromHexString(smallOrderPublicKeysHex[i]);
         await Assert.That(Ed25519Provider.Instance.Verify(torsionPk, largeMessage, sig)).IsFalse();
      }

      var nonCanonicalYEqualsP = Convert.FromHexString("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
      await Assert.That(Ed25519Provider.Instance.Verify(nonCanonicalYEqualsP, largeMessage, sig)).IsFalse();

      var nonCanonicalYAboveP = Convert.FromHexString("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
      await Assert.That(Ed25519Provider.Instance.Verify(nonCanonicalYAboveP, largeMessage, sig)).IsFalse();

      var forgedNonCanonicalR = sig.ToArray();
      nonCanonicalYEqualsP.CopyTo(forgedNonCanonicalR, 0);
      await Assert.That(Ed25519Provider.Instance.Verify(pub, largeMessage, forgedNonCanonicalR)).IsFalse();
   }
}
