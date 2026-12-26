using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Beskar.Tokens.Crypto;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class RfcEncodingAndCryptoConformanceTests
{
   [Test]
   public async Task Base64UrlMatchesRfc4648Section10AndSection5Vectors()
   {
      (string Plain, string Expected)[] vectors =
      [
         (string.Empty, string.Empty),
         ("f", "Zg"),
         ("fo", "Zm8"),
         ("foo", "Zm9v"),
         ("foob", "Zm9vYg"),
         ("fooba", "Zm9vYmE"),
         ("foobar", "Zm9vYmFy")
      ];

      for (var i = 0; i < vectors.Length; i++)
      {
         var plainBytes = Encoding.ASCII.GetBytes(vectors[i].Plain);
         var encoded = EncodeStrictBase64Url(plainBytes);
         await Assert.That(encoded).IsEqualTo(vectors[i].Expected);
         await Assert.That(StrictBase64Url.IsCanonicalBase64Url(encoded.AsSpan())).IsTrue();

         var okLen = StrictBase64Url.TryGetExactDecodedLength(encoded.Length, out var expectedLen);
         await Assert.That(okLen).IsTrue();
         await Assert.That(expectedLen).IsEqualTo(plainBytes.Length);

         var decoded = new byte[expectedLen];
         var okDec = StrictBase64Url.TryDecodeFromChars(encoded.AsSpan(), decoded, out var written);
         await Assert.That(okDec).IsTrue();
         await Assert.That(written).IsEqualTo(plainBytes.Length);
         await Assert.That(decoded.SequenceEqual(plainBytes)).IsTrue();
      }

      byte[] urlSafeBoundaryBytes = [0xFB, 0xFF, 0xBF, 0xF8, 0xFF, 0xFF];
      var urlSafeEncoded = EncodeStrictBase64Url(urlSafeBoundaryBytes);
      await Assert.That(urlSafeEncoded).IsEqualTo("-_-_-P__");
      await Assert.That(urlSafeEncoded.IndexOf('+', StringComparison.Ordinal)).IsEqualTo(-1);
      await Assert.That(urlSafeEncoded.IndexOf('/', StringComparison.Ordinal)).IsEqualTo(-1);
      await Assert.That(urlSafeEncoded.IndexOf('=', StringComparison.Ordinal)).IsEqualTo(-1);

      var roundTrip = new byte[urlSafeBoundaryBytes.Length];
      var decodedBoundary = StrictBase64Url.TryDecodeFromChars(urlSafeEncoded.AsSpan(), roundTrip, out var boundaryWritten);
      await Assert.That(decodedBoundary).IsTrue();
      await Assert.That(boundaryWritten).IsEqualTo(urlSafeBoundaryBytes.Length);
      await Assert.That(roundTrip.SequenceEqual(urlSafeBoundaryBytes)).IsTrue();
   }

   [Test]
   public async Task Base64UrlEnforcesExhaustiveRfc4648AlphabetAndSection35CanonicalPadBits()
   {
      const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
      var scratch = new byte[8];

      for (var code = 0; code <= 255; code++)
      {
         var ch = (char)code;
         var candidate = string.Concat("AAA", ch);
         var isValidChar = alphabet.IndexOf(ch, StringComparison.Ordinal) >= 0;
         var isCanonical = StrictBase64Url.IsCanonicalBase64Url(candidate.AsSpan());
         var canDecode = StrictBase64Url.TryDecodeFromChars(candidate.AsSpan(), scratch, out _);

         await Assert.That(isCanonical).IsEqualTo(isValidChar);
         await Assert.That(canDecode).IsEqualTo(isValidChar);
      }

      for (var idx = 0; idx < alphabet.Length; idx++)
      {
         var rem2 = string.Concat("Z", alphabet[idx]);
         var expectedRem2 = (idx & 0x0F) == 0;
         var okRem2 = StrictBase64Url.IsCanonicalBase64Url(rem2.AsSpan());
         var decRem2 = StrictBase64Url.TryDecodeFromChars(rem2.AsSpan(), scratch, out _);

         await Assert.That(okRem2).IsEqualTo(expectedRem2);
         await Assert.That(decRem2).IsEqualTo(expectedRem2);

         var rem3 = string.Concat("Zm", alphabet[idx]);
         var expectedRem3 = (idx & 0x03) == 0;
         var okRem3 = StrictBase64Url.IsCanonicalBase64Url(rem3.AsSpan());
         var decRem3 = StrictBase64Url.TryDecodeFromChars(rem3.AsSpan(), scratch, out _);

         await Assert.That(okRem3).IsEqualTo(expectedRem3);
         await Assert.That(decRem3).IsEqualTo(expectedRem3);
      }

      string[] impossibleLengths = ["A", "AAAAA", "Zg==", "Zm8=", "Zm9v=", "Zm9v\n", " Zm9v"];

      for (var i = 0; i < impossibleLengths.Length; i++)
      {
         var invalid = impossibleLengths[i];
         await Assert.That(StrictBase64Url.IsCanonicalBase64Url(invalid.AsSpan())).IsFalse();
         await Assert.That(StrictBase64Url.TryDecodeFromChars(invalid.AsSpan(), scratch, out _)).IsFalse();
      }
   }

   [Test]
   public async Task Base32MatchesRfc4648Section10VectorsCaseInsensitivityAndPaddingRules()
   {
      (string Plain, string Unpadded, string Padded)[] vectors =
      [
         (string.Empty, string.Empty, string.Empty),
         ("f", "MY", "MY======"),
         ("fo", "MZXQ", "MZXQ===="),
         ("foo", "MZXW6", "MZXW6==="),
         ("foob", "MZXW6YQ", "MZXW6YQ="),
         ("fooba", "MZXW6YTB", "MZXW6YTB"),
         ("foobar", "MZXW6YTBOI", "MZXW6YTBOI======")
      ];

      var buffer = new byte[32];

      for (var i = 0; i < vectors.Length; i++)
      {
         var plainBytes = Encoding.ASCII.GetBytes(vectors[i].Plain);
         var encoded = Base32Codec.Encode(plainBytes);
         await Assert.That(encoded).IsEqualTo(vectors[i].Unpadded);

         var okUpper = Base32Codec.TryDecode(vectors[i].Unpadded.AsSpan(), buffer, out var upperLen, allowSeparators: false);
         await Assert.That(okUpper).IsTrue();
         await Assert.That(upperLen).IsEqualTo(plainBytes.Length);
         await Assert.That(buffer.AsSpan(0, upperLen).SequenceEqual(plainBytes)).IsTrue();

         var lower = vectors[i].Unpadded.ToLowerInvariant();
         var okLower = Base32Codec.TryDecode(lower.AsSpan(), buffer, out var lowerLen, allowSeparators: false);
         await Assert.That(okLower).IsTrue();
         await Assert.That(lowerLen).IsEqualTo(plainBytes.Length);
         await Assert.That(buffer.AsSpan(0, lowerLen).SequenceEqual(plainBytes)).IsTrue();

         var okPaddedStrict = Base32Codec.TryDecode(vectors[i].Padded.AsSpan(), buffer, out var paddedStrictLen, allowSeparators: false);
         await Assert.That(okPaddedStrict).IsTrue();
         await Assert.That(paddedStrictLen).IsEqualTo(plainBytes.Length);
         await Assert.That(buffer.AsSpan(0, paddedStrictLen).SequenceEqual(plainBytes)).IsTrue();

         var okPaddedRelaxed = Base32Codec.TryDecode(vectors[i].Padded.AsSpan(), buffer, out var paddedLen, allowSeparators: true);
         await Assert.That(okPaddedRelaxed).IsTrue();
         await Assert.That(paddedLen).IsEqualTo(plainBytes.Length);
         await Assert.That(buffer.AsSpan(0, paddedLen).SequenceEqual(plainBytes)).IsTrue();
      }

      await Assert.That(Base32Codec.TryDecode("MZXW-6YTB OI".AsSpan(), buffer, out var sepLen, allowSeparators: true)).IsTrue();
      await Assert.That(sepLen).IsEqualTo(6);
      await Assert.That(Base32Codec.TryDecode("MZXW-6YTB OI".AsSpan(), buffer, out _, allowSeparators: false)).IsFalse();

      string[] badPadding = ["MY=", "MY===", "MY=======", "MZXQ==", "MZXW6=", "MZXW6YQ==", "MY==MY==", "========"];

      for (var i = 0; i < badPadding.Length; i++)
      {
         var okBad = Base32Codec.TryDecode(badPadding[i].AsSpan(), buffer, out _, allowSeparators: true);
         await Assert.That(okBad).IsFalse();
      }
   }

   [Test]
   public async Task Base32EnforcesExhaustiveRfc4648AlphabetAndSection35CanonicalPadBits()
   {
      const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
      var scratch = new byte[16];

      for (var code = 0; code <= 127; code++)
      {
         var ch = (char)code;
         var upper = char.ToUpperInvariant(ch);
         var isValid = alphabet.IndexOf(upper, StringComparison.Ordinal) >= 0;
         var candidate = string.Concat("AAA", ch, "AAAA");
         var decoded = Base32Codec.TryDecode(candidate.AsSpan(), scratch, out _, allowSeparators: false);

         await Assert.That(decoded).IsEqualTo(isValid);
      }

      for (var idx = 0; idx < alphabet.Length; idx++)
      {
         var ch = alphabet[idx];

         var rem2 = string.Concat("A", ch);
         await Assert.That(Base32Codec.TryDecode(rem2.AsSpan(), scratch, out _, allowSeparators: false))
            .IsEqualTo((idx & 0x03) == 0);

         var rem4 = string.Concat("AAA", ch);
         await Assert.That(Base32Codec.TryDecode(rem4.AsSpan(), scratch, out _, allowSeparators: false))
            .IsEqualTo((idx & 0x0F) == 0);

         var rem5 = string.Concat("AAAA", ch);
         await Assert.That(Base32Codec.TryDecode(rem5.AsSpan(), scratch, out _, allowSeparators: false))
            .IsEqualTo((idx & 0x01) == 0);

         var rem7 = string.Concat("AAAAAA", ch);
         await Assert.That(Base32Codec.TryDecode(rem7.AsSpan(), scratch, out _, allowSeparators: false))
            .IsEqualTo((idx & 0x07) == 0);
      }

      string[] impossibleLengths = ["A", "AAA", "AAAAAA", "AAAAAAAAA"];

      for (var i = 0; i < impossibleLengths.Length; i++)
      {
         await Assert.That(Base32Codec.TryDecode(impossibleLengths[i].AsSpan(), scratch, out _, allowSeparators: false))
            .IsFalse();
      }
   }

   [Test]
   public async Task Blake2bPassesOfficialRfc7693AppendixESelfTestAcrossKeyedAndUnkeyedModes()
   {
      var grandDigest = RunRfc7693AppendixESelfTest();
      await Assert.That(Convert.ToHexStringLower(grandDigest))
         .IsEqualTo("c23a7800d98123bd10f506c61e29da5603d763b8bbad2e737f5e765a7bccd475");
   }

   [Test]
   public async Task Blake2bStreamingIncrementalStateMatchesSingleShotAcrossAllBlockBoundariesAndRejectsInvalidBounds()
   {
      var payload = new byte[311];

      for (var i = 0; i < payload.Length; i++)
      {
         payload[i] = (byte)((i * 37 + 11) & 0xFF);
      }

      int[] digestLengths = [1, 16, 20, 32, 48, 64];
      int[] chunkSizes = [1, 3, 17, 63, 64, 127, 128, 129, 311];

      for (var d = 0; d < digestLengths.Length; d++)
      {
         var outLen = digestLengths[d];
         var singleShot = new byte[outLen];
         Blake2b.ComputeHash([], payload, singleShot);

         for (var c = 0; c < chunkSizes.Length; c++)
         {
            var streamed = ComputeStreamingBlake2b(payload, outLen, chunkSizes[c]);
            await Assert.That(streamed.SequenceEqual(singleShot)).IsTrue();
         }
      }

      var badOut0 = false;

      try
      {
         Blake2b.ComputeHash([], payload, []);
      }
      catch (ArgumentOutOfRangeException)
      {
         badOut0 = true;
      }

      var badOut65 = false;

      try
      {
         Blake2b.ComputeHash([], payload, new byte[65]);
      }
      catch (ArgumentOutOfRangeException)
      {
         badOut65 = true;
      }

      var badKey65 = false;

      try
      {
         Blake2b.ComputeHash(new byte[65], payload, new byte[32]);
      }
      catch (ArgumentOutOfRangeException)
      {
         badKey65 = true;
      }

      await Assert.That(badOut0).IsTrue();
      await Assert.That(badOut65).IsTrue();
      await Assert.That(badKey65).IsTrue();
   }

   [Test]
   public async Task XChaCha20MatchesDraftIrtfCfrgXChaChaVectorsAnd64BitCounterCarry()
   {
      var hKey = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
      var hNonce = Convert.FromHexString("000000090000004a0000000031415927");
      var subkey = new byte[32];
      XChaCha20.HChaCha20(hKey, hNonce, subkey);
      await Assert.That(Convert.ToHexStringLower(subkey))
         .IsEqualTo("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");

      var key = Convert.FromHexString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
      var nonce = Convert.FromHexString("404142434445464748494a4b4c4d4e4f5051525354555657");
      var plaintext = Encoding.ASCII.GetBytes(
         "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
      var expectedCiphertext = Convert.FromHexString(
         "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" +
         "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452" +
         "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9" +
         "21f9664c97637da9768812f615c68b13b52e");

      var actualCiphertext = new byte[plaintext.Length];
      XChaCha20.Transform(key, nonce, plaintext, actualCiphertext, initialCounter: 1UL);
      await Assert.That(actualCiphertext.SequenceEqual(expectedCiphertext)).IsTrue();

      var decrypted = new byte[plaintext.Length];
      XChaCha20.Transform(key, nonce, actualCiphertext, decrypted, initialCounter: 1UL);
      await Assert.That(decrypted.SequenceEqual(plaintext)).IsTrue();

      var zeros128 = new byte[128];
      var twoBlocks = new byte[128];
      XChaCha20.Transform(key, nonce, zeros128, twoBlocks, initialCounter: 0xFFFF_FFFFUL);

      var secondBlockDirect = new byte[64];
      XChaCha20.Transform(key, nonce, zeros128.AsSpan(0, 64), secondBlockDirect, initialCounter: 0x1_0000_0000UL);
      await Assert.That(twoBlocks.AsSpan(64, 64).SequenceEqual(secondBlockDirect)).IsTrue();
   }

   [Test]
   public async Task Aes256CtrMatchesOfficialNistSp80038aSectionF55AndF56VectorsAnd128BitCounterCarry()
   {
      var key = Convert.FromHexString("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
      var initialCounter = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
      var plaintext = Convert.FromHexString(
         "6bc1bee22e409f96e93d7e117393172a" +
         "ae2d8a571e03ac9c9eb76fac45af8e51" +
         "30c81c46a35ce411e5fbc1191a0a52ef" +
         "f69f2445df4f9b17ad2b417be66c3710");
      var expectedCiphertext = Convert.FromHexString(
         "601ec313775789a5b7a7f504bbf3d228" +
         "f443e3ca4d62b59aca84e990cacaf5c5" +
         "2b0930daa23de94ce87017ba2d84988d" +
         "dfc9c58db67aada613c2dd08457941a6");

      var encrypted = new byte[plaintext.Length];
      Aes256Ctr.Transform(key, initialCounter, plaintext, encrypted);
      await Assert.That(encrypted.SequenceEqual(expectedCiphertext)).IsTrue();

      var decrypted = new byte[expectedCiphertext.Length];
      Aes256Ctr.Transform(key, initialCounter, expectedCiphertext, decrypted);
      await Assert.That(decrypted.SequenceEqual(plaintext)).IsTrue();

      for (var partialLen = 1; partialLen <= 15; partialLen++)
      {
         var partialOut = new byte[partialLen];
         Aes256Ctr.Transform(key, initialCounter, plaintext.AsSpan(0, partialLen), partialOut);
         await Assert.That(partialOut.SequenceEqual(expectedCiphertext.AsSpan(0, partialLen))).IsTrue();
      }

      var maxCounter = new byte[16];
      Array.Fill(maxCounter, (byte)0xFF);
      var zeroCounter = new byte[16];
      var zeros32 = new byte[32];
      var wrapStream = new byte[32];
      Aes256Ctr.Transform(key, maxCounter, zeros32, wrapStream);

      var blockAtZero = new byte[16];
      Aes256Ctr.Transform(key, zeroCounter, zeros32.AsSpan(0, 16), blockAtZero);
      await Assert.That(wrapStream.AsSpan(16, 16).SequenceEqual(blockAtZero)).IsTrue();
   }

   [Test]
   public async Task Ed25519MatchesRfc8032Section71TestShaAbcAndEnforcesSection517StrictVerificationRules()
   {
      var provider = Ed25519Provider.Instance;

      var seedShaAbc = Convert.FromHexString("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42");
      var expectedPubShaAbc = Convert.FromHexString("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf");
      var messageShaAbc = SHA512.HashData("abc"u8);
      var expectedSigShaAbc = Convert.FromHexString(
         "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589" +
         "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704");

      var actualPub = new byte[32];
      var actualSig = new byte[64];
      provider.DerivePublicKey(seedShaAbc, actualPub);
      provider.Sign(seedShaAbc, actualPub, messageShaAbc, actualSig);

      await Assert.That(actualPub.SequenceEqual(expectedPubShaAbc)).IsTrue();
      await Assert.That(actualSig.SequenceEqual(expectedSigShaAbc)).IsTrue();
      await Assert.That(provider.Verify(actualPub, messageShaAbc, actualSig)).IsTrue();

      var sigWithSExactL = actualSig.ToArray();
      BinaryPrimitives.WriteUInt64LittleEndian(sigWithSExactL.AsSpan(32, 8), 0x5812631A5CF5D3EDUL);
      BinaryPrimitives.WriteUInt64LittleEndian(sigWithSExactL.AsSpan(40, 8), 0x14DEF9DEA2F79CD6UL);
      BinaryPrimitives.WriteUInt64LittleEndian(sigWithSExactL.AsSpan(48, 8), 0x0000000000000000UL);
      BinaryPrimitives.WriteUInt64LittleEndian(sigWithSExactL.AsSpan(56, 8), 0x1000000000000000UL);
      await Assert.That(provider.Verify(actualPub, messageShaAbc, sigWithSExactL)).IsFalse();

      var sigWithSPlus1 = sigWithSExactL.ToArray();
      sigWithSPlus1[32] += 1;
      await Assert.That(provider.Verify(actualPub, messageShaAbc, sigWithSPlus1)).IsFalse();

      byte[][] nonCanonicalPoints =
      [
         Convert.FromHexString("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
         Convert.FromHexString("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
         Convert.FromHexString("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
         Convert.FromHexString("0100000000000000000000000000000000000000000000000000000000000080"),
         Convert.FromHexString("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
      ];

      for (var i = 0; i < nonCanonicalPoints.Length; i++)
      {
         await Assert.That(EdwardsPoint25519.TryDecode(nonCanonicalPoints[i], out _)).IsFalse();
         await Assert.That(provider.Verify(nonCanonicalPoints[i], messageShaAbc, actualSig)).IsFalse();

         var badRSig = actualSig.ToArray();
         nonCanonicalPoints[i].CopyTo(badRSig, 0);
         await Assert.That(provider.Verify(actualPub, messageShaAbc, badRSig)).IsFalse();
      }

      byte[][] allEightSmallOrderPoints =
      [
         Convert.FromHexString("0100000000000000000000000000000000000000000000000000000000000000"),
         Convert.FromHexString("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
         Convert.FromHexString("0000000000000000000000000000000000000000000000000000000000000000"),
         Convert.FromHexString("0000000000000000000000000000000000000000000000000000000000000080"),
         Convert.FromHexString("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
         Convert.FromHexString("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
         Convert.FromHexString("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
         Convert.FromHexString("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa")
      ];

      for (var i = 0; i < allEightSmallOrderPoints.Length; i++)
      {
         var decoded = EdwardsPoint25519.TryDecode(allEightSmallOrderPoints[i], out var point);
         await Assert.That(decoded).IsTrue();
         await Assert.That(Ed25519Provider.IsSmallOrderPoint(point)).IsTrue();
         await Assert.That(provider.Verify(allEightSmallOrderPoints[i], messageShaAbc, actualSig)).IsFalse();
      }

      for (var bit = 0; bit < 64; bit++)
      {
         var flipped = actualSig.ToArray();
         flipped[bit] ^= 0x01;
         await Assert.That(provider.Verify(actualPub, messageShaAbc, flipped)).IsFalse();
      }
   }

   [Test]
   public async Task Crc32MatchesIeee8023StandardVectorsAndDetectsAllSingleBitFlips()
   {
      await Assert.That(Crc32Checksum.Compute([])).IsEqualTo(0x0000_0000u);
      await Assert.That(Crc32Checksum.Compute("123456789"u8)).IsEqualTo(0xCBF4_3926u);
      await Assert.That(Crc32Checksum.ComputeAscii("123456789".AsSpan())).IsEqualTo(0xCBF4_3926u);
      await Assert.That(Crc32Checksum.Compute("The quick brown fox jumps over the lazy dog"u8)).IsEqualTo(0x414F_A339u);

      var sample = Encoding.ASCII.GetBytes("bsk_live_rfc8023_conformance_vector");
      var baseline = Crc32Checksum.Compute(sample);
      await Assert.That(Crc32Checksum.ComputeAscii("bsk_live_rfc8023_conformance_vector".AsSpan())).IsEqualTo(baseline);

      for (var byteIdx = 0; byteIdx < sample.Length; byteIdx++)
      {
         for (var bitIdx = 0; bitIdx < 8; bitIdx++)
         {
            var mutated = sample.ToArray();
            mutated[byteIdx] ^= (byte)(1 << bitIdx);
            await Assert.That(Crc32Checksum.Compute(mutated)).IsNotEqualTo(baseline);
         }
      }
   }

   private static byte[] RunRfc7693AppendixESelfTest()
   {
      int[] mdLens = [20, 32, 48, 64];
      int[] inLens = [0, 3, 128, 129, 255, 1024];

      var input = new byte[1024];
      var digest = new byte[64];
      var key = new byte[64];

      Span<ulong> h = stackalloc ulong[8];
      Span<byte> block = stackalloc byte[128];
      Span<ulong> m = stackalloc ulong[16];
      Span<ulong> v = stackalloc ulong[16];

      var ctx = new Blake2bIncrementalState(32, h, block, m, v);

      for (var i = 0; i < mdLens.Length; i++)
      {
         var outLen = mdLens[i];

         for (var j = 0; j < inLens.Length; j++)
         {
            var inLen = inLens[j];
            FillRfc7693SelfTestSequence(input.AsSpan(0, inLen), (uint)inLen);

            Blake2b.ComputeHash([], input.AsSpan(0, inLen), digest.AsSpan(0, outLen));
            ctx.Update(digest.AsSpan(0, outLen));

            FillRfc7693SelfTestSequence(key.AsSpan(0, outLen), (uint)outLen);
            Blake2b.ComputeHash(key.AsSpan(0, outLen), input.AsSpan(0, inLen), digest.AsSpan(0, outLen));
            ctx.Update(digest.AsSpan(0, outLen));
         }
      }

      var finalDigest = new byte[32];
      ctx.FinalizeTo(finalDigest);
      return finalDigest;
   }

   private static void FillRfc7693SelfTestSequence(Span<byte> destination, uint seed)
   {
      var a = unchecked(0xDEAD4BADu * seed);
      var b = 1u;

      for (var i = 0; i < destination.Length; i++)
      {
         var t = unchecked(a + b);
         a = b;
         b = t;
         destination[i] = (byte)(t >> 24);
      }
   }

   private static byte[] ComputeStreamingBlake2b(byte[] payload, int digestLength, int chunkSize)
   {
      Span<ulong> h = stackalloc ulong[8];
      Span<byte> block = stackalloc byte[128];
      Span<ulong> m = stackalloc ulong[16];
      Span<ulong> v = stackalloc ulong[16];

      var state = new Blake2bIncrementalState(digestLength, h, block, m, v);

      for (var offset = 0; offset < payload.Length; offset += chunkSize)
      {
         var len = Math.Min(chunkSize, payload.Length - offset);
         state.Update(payload.AsSpan(offset, len));
      }

      var output = new byte[digestLength];
      state.FinalizeTo(output);
      return output;
   }

   private static string EncodeStrictBase64Url(ReadOnlySpan<byte> bytes)
   {
      var chars = new char[StrictBase64Url.GetEncodedLength(bytes.Length)];
      var written = StrictBase64Url.EncodeToChars(bytes, chars);
      return new string(chars, 0, written);
   }
}
