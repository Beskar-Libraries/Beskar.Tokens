using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Tokens.Crypto;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class CryptoAndCodecComprehensiveTests
{
   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(2)]
   [Arguments(3)]
   [Arguments(4)]
   [Arguments(5)]
   [Arguments(6)]
   [Arguments(7)]
   [Arguments(15)]
   [Arguments(16)]
   [Arguments(31)]
   [Arguments(32)]
   [Arguments(63)]
   [Arguments(64)]
   public async Task StrictBase64UrlRoundTripsAcrossAllRemainderLengths(int byteLength)
   {
      var input = CreateDeterministicBytes(byteLength, seed: 17 + byteLength);
      var encodedLen = StrictBase64Url.GetEncodedLength(byteLength);
      var chars = new char[encodedLen];
      var utf8 = new byte[encodedLen];

      var charsWritten = StrictBase64Url.EncodeToChars(input, chars);
      var utf8Written = StrictBase64Url.EncodeToUtf8(input, utf8);

      await Assert.That(charsWritten).IsEqualTo(encodedLen);
      await Assert.That(utf8Written).IsEqualTo(encodedLen);
      await Assert.That(Encoding.ASCII.GetString(utf8)).IsEqualTo(new string(chars));
      await Assert.That(StrictBase64Url.IsCanonicalBase64Url(chars)).IsTrue();
      await Assert.That(StrictBase64Url.TryGetExactDecodedLength(encodedLen, out var exactLen)).IsTrue();
      await Assert.That(exactLen).IsEqualTo(byteLength);

      var decoded = new byte[byteLength];
      var ok = StrictBase64Url.TryDecodeFromChars(chars, decoded, out var bytesWritten);

      await Assert.That(ok).IsTrue();
      await Assert.That(bytesWritten).IsEqualTo(byteLength);
      await Assert.That(decoded.SequenceEqual(input)).IsTrue();
   }

   [Test]
   [Arguments("A")]
   [Arguments("ABCDE")]
   [Arguments("AA==")]
   [Arguments("AAA=")]
   [Arguments("AB")]
   [Arguments("AF")]
   [Arguments("AAB")]
   [Arguments("AA+A")]
   [Arguments("AA/A")]
   [Arguments("AA A")]
   [Arguments("AA\tA")]
   [Arguments("AA\nA")]
   [Arguments("AA\rA")]
   [Arguments("AA!A")]
   [Arguments("AA@A")]
   [Arguments("éééé")]
   public async Task StrictBase64UrlRejectsNonCanonicalAndInvalidInputs(string invalidInput)
   {
      var buf = new byte[64];

      await Assert.That(StrictBase64Url.IsCanonicalBase64Url(invalidInput.AsSpan())).IsFalse();
      await Assert.That(StrictBase64Url.TryDecodeFromChars(invalidInput.AsSpan(), buf, out var written)).IsFalse();
      await Assert.That(written).IsEqualTo(0);
   }

   [Test]
   [Arguments(-1)]
   [Arguments(1)]
   [Arguments(5)]
   [Arguments(9)]
   [Arguments(13)]
   public async Task StrictBase64UrlRejectsInvalidDecodedLengths(int invalidLength)
   {
      await Assert.That(StrictBase64Url.TryGetExactDecodedLength(invalidLength, out var decoded)).IsFalse();
      await Assert.That(decoded).IsEqualTo(0);
   }

   [Test]
   public async Task StrictBase64UrlRejectsTooSmallDestinationBuffer()
   {
      var buf = new byte[2];

      await Assert.That(StrictBase64Url.TryDecodeFromChars("AAAA".AsSpan(), buf, out var written)).IsFalse();
      await Assert.That(written).IsEqualTo(0);
   }

   [Test]
   [Arguments("", "")]
   [Arguments("f", "MY")]
   [Arguments("fo", "MZXQ")]
   [Arguments("foo", "MZXW6")]
   [Arguments("foob", "MZXW6YQ")]
   [Arguments("fooba", "MZXW6YTB")]
   [Arguments("foobar", "MZXW6YTBOI")]
   public async Task Base32CodecMatchesRfc4648Vectors(string plainAscii, string expectedBase32)
   {
      var bytes = Encoding.ASCII.GetBytes(plainAscii);
      var encoded = Base32Codec.Encode(bytes);

      await Assert.That(encoded).IsEqualTo(expectedBase32);
      await Assert.That(Base32Codec.GetEncodedLength(bytes.Length)).IsEqualTo(expectedBase32.Length);

      var decoded = new byte[Math.Max(1, Base32Codec.GetMaxDecodedLength(encoded.Length))];
      var ok = Base32Codec.TryDecode(encoded.AsSpan(), decoded, out var written);

      await Assert.That(ok).IsTrue();
      await Assert.That(Encoding.ASCII.GetString(decoded, 0, written)).IsEqualTo(plainAscii);
   }

   [Test]
   [Arguments("mzxw6ytboi", "foobar", true)]
   [Arguments("MZXW-6YTB-OI", "foobar", true)]
   [Arguments("MZXW 6YTB OI", "foobar", true)]
   [Arguments("MZXW6YTBOI======", "foobar", true)]
   [Arguments("MY======", "f", true)]
   [Arguments("MZXQ====", "fo", true)]
   [Arguments("MZXW6===", "foo", true)]
   [Arguments("MZXW6YQ=", "foob", true)]
   public async Task Base32CodecDecodesCaseInsensitivePaddedAndSeparatedInputs(
      string input,
      string expectedAscii,
      bool allowSeparators)
   {
      var decoded = new byte[32];
      var ok = Base32Codec.TryDecode(input.AsSpan(), decoded, out var written, allowSeparators);

      await Assert.That(ok).IsTrue();
      await Assert.That(Encoding.ASCII.GetString(decoded, 0, written)).IsEqualTo(expectedAscii);
   }

   [Test]
   [Arguments("A", true)]
   [Arguments("ABC", true)]
   [Arguments("ABCDEF", true)]
   [Arguments("MZXW6YTB=", true)]
   [Arguments("MY=", true)]
   [Arguments("MY========", true)]
   [Arguments("========", true)]
   [Arguments("MZ=XW6", true)]
   [Arguments("MZXW6YTB0", true)]
   [Arguments("MZXW6YTB1", true)]
   [Arguments("MZXW6YTB8", true)]
   [Arguments("MZXW6YTB9", true)]
   [Arguments("MZ", true)]
   [Arguments("MZXW-6YTB", false)]
   [Arguments("MZXW 6YTB", false)]
   public async Task Base32CodecRejectsMalformedInputs(string invalidInput, bool allowSeparators)
   {
      var decoded = new byte[32];
      var ok = Base32Codec.TryDecode(invalidInput.AsSpan(), decoded, out var written, allowSeparators);

      await Assert.That(ok).IsFalse();
      await Assert.That(written).IsEqualTo(0);
   }

   [Test]
   public async Task Base32CodecRejectsInsufficientEncodeAndDecodeBuffers()
   {
      var input = CreateDeterministicBytes(10, seed: 42);
      var smallChars = new char[Base32Codec.GetEncodedLength(10) - 1];

      await Assert.That(Base32Codec.TryEncode(input, smallChars, out var charsWritten)).IsFalse();
      await Assert.That(charsWritten).IsEqualTo(0);

      var encoded = Base32Codec.Encode(input);
      var smallBytes = new byte[9];

      await Assert.That(Base32Codec.TryDecode(encoded.AsSpan(), smallBytes, out var bytesWritten)).IsFalse();
      await Assert.That(bytesWritten).IsEqualTo(0);
   }

   [Test]
   [Arguments(0u)]
   [Arguments(1u)]
   [Arguments(61u)]
   [Arguments(62u)]
   [Arguments(3843u)]
   [Arguments(65535u)]
   [Arguments(0x7FFF_FFFFu)]
   [Arguments(0xCBF4_3926u)]
   [Arguments(uint.MaxValue)]
   public async Task Base62CodecRoundTripsFixedWidthUInt32Values(uint value)
   {
      var encoded = new char[6];
      Base62Codec.EncodeUInt32Fixed6(value, encoded);

      var ok = Base62Codec.TryDecodeUInt32Fixed6(encoded, out var decoded);

      await Assert.That(ok).IsTrue();
      await Assert.That(decoded).IsEqualTo(value);
      await Assert.That(Base62Codec.IsValidBase62(encoded)).IsTrue();
   }

   [Test]
   [Arguments("")]
   [Arguments("00000")]
   [Arguments("0000000")]
   [Arguments("zzzzzz")]
   [Arguments("4gfFC4")]
   [Arguments("00000-")]
   [Arguments("00000_")]
   [Arguments("00000 ")]
   public async Task Base62CodecRejectsInvalidFixed6Inputs(string invalidInput)
   {
      await Assert.That(Base62Codec.TryDecodeUInt32Fixed6(invalidInput.AsSpan(), out var decoded)).IsFalse();
      await Assert.That(decoded).IsEqualTo(0u);
   }

   [Test]
   [Arguments(1)]
   [Arguments(16)]
   [Arguments(32)]
   [Arguments(64)]
   [Arguments(128)]
   public async Task Base62CodecGeneratesValidRandomStringsOfRequestedLength(int length)
   {
      var chars = new char[length];
      Base62Codec.FillRandomBase62(chars);

      await Assert.That(Base62Codec.IsValidBase62(chars)).IsTrue();
   }

   [Test]
   [Arguments("", 0x0000_0000u)]
   [Arguments("123456789", 0xCBF4_3926u)]
   [Arguments("a", 0xE8B7_BE43u)]
   [Arguments("abc", 0x3524_41C2u)]
   [Arguments("The quick brown fox jumps over the lazy dog", 0x414F_A339u)]
   public async Task Crc32ChecksumMatchesIeee8023VectorsAndAsciiParity(string input, uint expectedCrc)
   {
      var bytes = Encoding.ASCII.GetBytes(input);
      var byteCrc = Crc32Checksum.Compute(bytes);
      var asciiCrc = Crc32Checksum.ComputeAscii(input.AsSpan());

      await Assert.That(byteCrc).IsEqualTo(expectedCrc);
      await Assert.That(asciiCrc).IsEqualTo(expectedCrc);
   }

   [Test]
   [Arguments(1)]
   [Arguments(16)]
   [Arguments(20)]
   [Arguments(32)]
   [Arguments(48)]
   [Arguments(64)]
   public async Task Blake2bMatchesIncrementalStreamingAcrossDigestAndChunkSizes(int digestLength)
   {
      var payload = CreateDeterministicBytes(300, seed: 91 + digestLength);
      var oneShot = new byte[digestLength];
      Blake2b.ComputeHash([], payload, oneShot);

      var streamed = ComputeIncrementalBlake2b(payload, digestLength, chunkSize: 19);
      var singleByteStreamed = ComputeIncrementalBlake2b(payload, digestLength, chunkSize: 1);
      var blockBoundaryStreamed = ComputeIncrementalBlake2b(payload, digestLength, chunkSize: 128);

      await Assert.That(streamed.SequenceEqual(oneShot)).IsTrue();
      await Assert.That(singleByteStreamed.SequenceEqual(oneShot)).IsTrue();
      await Assert.That(blockBoundaryStreamed.SequenceEqual(oneShot)).IsTrue();
   }

   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(16)]
   [Arguments(32)]
   [Arguments(64)]
   public async Task Blake2bKeyedMacDependsOnKeyAndInputLengths(int keyLength)
   {
      var key = CreateDeterministicBytes(keyLength, seed: 11);
      var data = CreateDeterministicBytes(135, seed: 22);
      var macA = new byte[32];
      var macB = new byte[32];

      Blake2b.ComputeHash(key, data, macA);
      data[0] ^= 0x01;
      Blake2b.ComputeHash(key, data, macB);

      await Assert.That(macA.SequenceEqual(macB)).IsFalse();

      if (keyLength > 0)
      {
         data[0] ^= 0x01;
         key[0] ^= 0x01;
         Blake2b.ComputeHash(key, data, macB);
         await Assert.That(macA.SequenceEqual(macB)).IsFalse();
      }
   }

   [Test]
   [Arguments(0, 0)]
   [Arguments(0, 65)]
   [Arguments(65, 32)]
   public async Task Blake2bRejectsOutOfRangeKeyAndDigestLengths(int keyLen, int digestLen)
   {
      var key = new byte[keyLen];
      var dest = new byte[digestLen];
      var threw = false;

      try
      {
         Blake2b.ComputeHash(key, "hello"u8, dest);
      }
      catch (ArgumentOutOfRangeException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   [Arguments(0, 0UL)]
   [Arguments(1, 0UL)]
   [Arguments(63, 0UL)]
   [Arguments(64, 0UL)]
   [Arguments(65, 0UL)]
   [Arguments(128, 1UL)]
   [Arguments(257, 0xFFFF_FFFFUL)]
   [Arguments(512, 42UL)]
   public async Task XChaCha20EncryptDecryptRoundTripsAndRespectsInitialCounter(int length, ulong initialCounter)
   {
      var key = CreateDeterministicBytes(32, seed: 3);
      var nonce = CreateDeterministicBytes(24, seed: 7);
      var plaintext = CreateDeterministicBytes(length, seed: 13 + length);
      var ciphertext = new byte[length];
      var decrypted = new byte[length];

      XChaCha20.Transform(key, nonce, plaintext, ciphertext, initialCounter);
      XChaCha20.Transform(key, nonce, ciphertext, decrypted, initialCounter);

      await Assert.That(decrypted.SequenceEqual(plaintext)).IsTrue();

      if (length > 0)
      {
         await Assert.That(ciphertext.SequenceEqual(plaintext)).IsFalse();

         var otherCounter = new byte[length];
         XChaCha20.Transform(key, nonce, plaintext, otherCounter, initialCounter + 1UL);
         await Assert.That(otherCounter.SequenceEqual(ciphertext)).IsFalse();
      }
   }

   [Test]
   [Arguments(31, 24, 16)]
   [Arguments(33, 24, 16)]
   [Arguments(32, 23, 16)]
   [Arguments(32, 25, 16)]
   [Arguments(32, 24, 15)]
   public async Task XChaCha20RejectsInvalidBufferSizes(int keyLen, int nonceLen, int outLen)
   {
      var key = new byte[keyLen];
      var nonce = new byte[nonceLen];
      var input = new byte[16];
      var output = new byte[outLen];
      var threw = false;

      try
      {
         XChaCha20.Transform(key, nonce, input, output);
      }
      catch (ArgumentException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(15)]
   [Arguments(16)]
   [Arguments(17)]
   [Arguments(48)]
   [Arguments(130)]
   public async Task Aes256CtrRoundTripsAndHandlesBigEndianCounterCarry(int length)
   {
      var key = CreateDeterministicBytes(32, seed: 55);
      var counter = new byte[16];
      counter[15] = 0xFE;
      counter[14] = 0xFF;

      var plaintext = CreateDeterministicBytes(length, seed: 77 + length);
      var ciphertext = new byte[length];
      var decrypted = new byte[length];

      Aes256Ctr.Transform(key, counter, plaintext, ciphertext);
      Aes256Ctr.Transform(key, counter, ciphertext, decrypted);

      await Assert.That(decrypted.SequenceEqual(plaintext)).IsTrue();

      if (length > 0)
      {
         await Assert.That(ciphertext.SequenceEqual(plaintext)).IsFalse();
      }
   }

   [Test]
   [Arguments(16, 16, 16)]
   [Arguments(32, 12, 16)]
   [Arguments(32, 16, 15)]
   public async Task Aes256CtrRejectsInvalidKeyNonceOrDestinationSizes(int keyLen, int nonceLen, int outLen)
   {
      var key = new byte[keyLen];
      var nonce = new byte[nonceLen];
      var input = new byte[16];
      var output = new byte[outLen];
      var threw = false;

      try
      {
         Aes256Ctr.Transform(key, nonce, input, output);
      }
      catch (ArgumentException)
      {
         threw = true;
      }

      await Assert.That(threw).IsTrue();
   }

   [Test]
   public async Task PasetoPaePreventsConcatenationAmbiguityFor4And5Pieces()
   {
      var lenA = PasetoPae.ComputeLength("ab"u8, "c"u8, "d"u8, ""u8);
      var lenB = PasetoPae.ComputeLength("a"u8, "bc"u8, "d"u8, ""u8);
      var bufA = new byte[lenA];
      var bufB = new byte[lenB];

      var writtenA = PasetoPae.Encode(bufA, "ab"u8, "c"u8, "d"u8, ""u8);
      var writtenB = PasetoPae.Encode(bufB, "a"u8, "bc"u8, "d"u8, ""u8);

      await Assert.That(writtenA).IsEqualTo(lenA);
      await Assert.That(writtenB).IsEqualTo(lenB);
      await Assert.That(BinaryPrimitives.ReadUInt64LittleEndian(bufA)).IsEqualTo(4UL);
      await Assert.That(bufA.SequenceEqual(bufB)).IsFalse();

      var len5A = PasetoPae.ComputeLength("h"u8, "ab"u8, "c"u8, "f"u8, "i"u8);
      var len5B = PasetoPae.ComputeLength("h"u8, "a"u8, "bc"u8, "f"u8, "i"u8);
      var buf5A = new byte[len5A];
      var buf5B = new byte[len5B];

      var written5A = PasetoPae.Encode(buf5A, "h"u8, "ab"u8, "c"u8, "f"u8, "i"u8);
      var written5B = PasetoPae.Encode(buf5B, "h"u8, "a"u8, "bc"u8, "f"u8, "i"u8);

      await Assert.That(written5A).IsEqualTo(len5A);
      await Assert.That(written5B).IsEqualTo(len5B);
      await Assert.That(BinaryPrimitives.ReadUInt64LittleEndian(buf5A)).IsEqualTo(5UL);
      await Assert.That(buf5A.SequenceEqual(buf5B)).IsFalse();
   }

   [Test]
   [Arguments("192.0.2.1", "192.0.2.1", true)]
   [Arguments("192.0.2.1", "192.0.2.0/24", true)]
   [Arguments("192.0.2.255", "192.0.2.0/24", true)]
   [Arguments("192.0.3.1", "192.0.2.0/24", false)]
   [Arguments("10.1.2.3", "0.0.0.0/0", true)]
   [Arguments("10.1.2.3", "10.0.0.0/8", true)]
   [Arguments("11.1.2.3", "10.0.0.0/8", false)]
   [Arguments("::ffff:192.0.2.42", "192.0.2.0/24", true)]
   [Arguments("192.0.2.42", "::ffff:192.0.2.0/120", true)]
   [Arguments("192.0.3.42", "::ffff:192.0.2.0/120", false)]
   [Arguments("2001:db8::1", "2001:db8::/32", true)]
   [Arguments("2001:db8:ffff::1", "2001:db8::/32", true)]
   [Arguments("2001:db9::1", "2001:db8::/32", false)]
   [Arguments("2001:db8::1", "2001:db8::1/128", true)]
   [Arguments("2001:db8::2", "2001:db8::1/128", false)]
   [Arguments("2001:db8::1", "::/0", true)]
   [Arguments("2001:db8::1", "192.0.2.0/24", false)]
   [Arguments("192.0.2.1", "2001:db8::/32", false)]
   [Arguments("", "192.0.2.0/24", false)]
   [Arguments("not-an-ip", "192.0.2.0/24", false)]
   [Arguments("010.0.0.1", "10.0.0.0/8", false)]
   [Arguments("10.1", "10.0.0.0/8", false)]
   public async Task CidrMatcherEvaluatesIpv4Ipv6MappedAndMalformedInputs(string remoteIp, string cidr, bool expectedMatch)
   {
      string[] rules = [cidr];
      var matched = CidrMatcher.MatchesAny(remoteIp.AsSpan(), rules);

      await Assert.That(matched).IsEqualTo(expectedMatch);
   }

   [Test]
   [Arguments("192.0.2.0/24", true)]
   [Arguments("192.0.2.1", true)]
   [Arguments("0.0.0.0/0", true)]
   [Arguments("2001:db8::/64", true)]
   [Arguments("::ffff:192.0.2.0/120", true)]
   [Arguments("", false)]
   [Arguments("192.0.2.0/33", false)]
   [Arguments("192.0.2.0/-1", false)]
   [Arguments("2001:db8::/129", false)]
   [Arguments("::ffff:192.0.2.0/64", false)]
   [Arguments("01.2.3.4/24", false)]
   [Arguments("1.2.3/24", false)]
   [Arguments("256.0.0.1/24", false)]
   [Arguments("1.2.3.4/abc", false)]
   [Arguments("1.2.3.4/", false)]
   public async Task CidrMatcherRuleValidationEnforcesStrictCanonicalSyntax(string rule, bool expectedValid)
   {
      await Assert.That(CidrMatcher.IsValidRule(rule.AsSpan())).IsEqualTo(expectedValid);
   }

   [Test]
   [Arguments(0)]
   [Arguments(1)]
   [Arguments(31)]
   [Arguments(64)]
   [Arguments(255)]
   [Arguments(1024)]
   public async Task Ed25519ProviderSignsVerifiesAndRejectsTamperedMessagesAndSignatures(int messageLength)
   {
      var seed = CreateDeterministicBytes(32, seed: 101 + messageLength);
      var publicKey = new byte[32];
      Ed25519Provider.Instance.DerivePublicKey(seed, publicKey);

      var message = CreateDeterministicBytes(messageLength, seed: 202 + messageLength);
      var signature = new byte[64];
      var signature2 = new byte[64];

      Ed25519Provider.Instance.Sign(seed, publicKey, message, signature);
      Ed25519Provider.Instance.Sign(seed, publicKey, message, signature2);

      await Assert.That(signature.SequenceEqual(signature2)).IsTrue();
      await Assert.That(Ed25519Provider.Instance.Verify(publicKey, message, signature)).IsTrue();

      signature[0] ^= 0x01;
      await Assert.That(Ed25519Provider.Instance.Verify(publicKey, message, signature)).IsFalse();
      signature[0] ^= 0x01;

      signature[63] ^= 0x01;
      await Assert.That(Ed25519Provider.Instance.Verify(publicKey, message, signature)).IsFalse();
      signature[63] ^= 0x01;

      if (messageLength > 0)
      {
         message[messageLength / 2] ^= 0x80;
         await Assert.That(Ed25519Provider.Instance.Verify(publicKey, message, signature)).IsFalse();
      }
   }

   [Test]
   public async Task Ed25519ProviderRejectsInvalidBufferLengthsAndSmallOrderKeys()
   {
      var seed = CreateDeterministicBytes(32, seed: 5);
      var pub = new byte[32];
      Ed25519Provider.Instance.DerivePublicKey(seed, pub);
      var sig = new byte[64];
      Ed25519Provider.Instance.Sign(seed, pub, "msg"u8, sig);

      var shortSeedThrew = false;

      try
      {
         Ed25519Provider.Instance.DerivePublicKey(new byte[31], pub);
      }
      catch (ArgumentException)
      {
         shortSeedThrew = true;
      }

      var shortPubThrew = false;

      try
      {
         Ed25519Provider.Instance.DerivePublicKey(seed, new byte[31]);
      }
      catch (ArgumentException)
      {
         shortPubThrew = true;
      }

      var shortSigThrew = false;

      try
      {
         Ed25519Provider.Instance.Sign(seed, pub, "msg"u8, new byte[63]);
      }
      catch (ArgumentException)
      {
         shortSigThrew = true;
      }

      await Assert.That(shortSeedThrew).IsTrue();
      await Assert.That(shortPubThrew).IsTrue();
      await Assert.That(shortSigThrew).IsTrue();

      await Assert.That(Ed25519Provider.Instance.Verify(new byte[31], "msg"u8, sig)).IsFalse();
      await Assert.That(Ed25519Provider.Instance.Verify(pub, "msg"u8, new byte[63])).IsFalse();

      var identityPoint = new byte[32];
      identityPoint[0] = 1;
      await Assert.That(Ed25519Provider.Instance.Verify(identityPoint, "msg"u8, sig)).IsFalse();
   }

   [Test]
   public async Task Ed25519ProviderRejectsMismatchedPublicKeyAndSupportsSeedOnlySigning()
   {
      var seedA = CreateDeterministicBytes(32, seed: 41);
      var seedB = CreateDeterministicBytes(32, seed: 42);
      var pubA = new byte[32];
      var pubB = new byte[32];
      Ed25519Provider.Instance.DerivePublicKey(seedA, pubA);
      Ed25519Provider.Instance.DerivePublicKey(seedB, pubB);

      var mismatchedThrew = false;
      var sig = new byte[64];

      try
      {
         Ed25519Provider.Instance.Sign(seedA, pubB, "payload"u8, sig);
      }
      catch (ArgumentException)
      {
         mismatchedThrew = true;
      }

      await Assert.That(mismatchedThrew).IsTrue();

      var sigFromSeedOnly = new byte[64];
      var sigFromVerifiedPub = new byte[64];
      Ed25519Provider.Instance.Sign(seedA, "payload"u8, sigFromSeedOnly);
      Ed25519Provider.Instance.Sign(seedA, pubA, "payload"u8, sigFromVerifiedPub);

      await Assert.That(sigFromSeedOnly.SequenceEqual(sigFromVerifiedPub)).IsTrue();
      await Assert.That(Ed25519Provider.Instance.Verify(pubA, "payload"u8, sigFromSeedOnly)).IsTrue();
   }

   [Test]
   public async Task ZeroingPooledBufferWriterGrowsCleanlyAndThrowsAfterDispose()
   {
      var writer = new ZeroingPooledBufferWriter(initialCapacity: 64);

      for (var i = 0; i < 16; i++)
      {
         var span = writer.GetSpan(32);
         span[..32].Fill((byte)(i + 1));
         writer.Advance(32);
      }

      var mem = writer.GetMemory(16);
      mem.Span[..16].Fill(0xAB);
      writer.Advance(16);

      var snapshot = writer.WrittenSpan.ToArray();
      await Assert.That(snapshot.Length).IsEqualTo((16 * 32) + 16);
      await Assert.That(snapshot[0]).IsEqualTo((byte)1);
      await Assert.That(snapshot[^1]).IsEqualTo((byte)0xAB);

      var negativeAdvanceThrew = false;

      try
      {
         writer.Advance(-1);
      }
      catch (ArgumentOutOfRangeException)
      {
         negativeAdvanceThrew = true;
      }

      await Assert.That(negativeAdvanceThrew).IsTrue();

      writer.Dispose();
      writer.Dispose();

      var readAfterDisposeThrew = false;

      try
      {
         _ = writer.WrittenSpan.Length;
      }
      catch (ObjectDisposedException)
      {
         readAfterDisposeThrew = true;
      }

      await Assert.That(readAfterDisposeThrew).IsTrue();
   }

   private static byte[] ComputeIncrementalBlake2b(byte[] payload, int digestLength, int chunkSize)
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

   private static byte[] CreateDeterministicBytes(int length, int seed)
   {
      var bytes = new byte[length];

      for (var i = 0; i < length; i++)
      {
         bytes[i] = (byte)((i * 31 + seed * 17) & 0xFF);
      }

      return bytes;
   }
}
