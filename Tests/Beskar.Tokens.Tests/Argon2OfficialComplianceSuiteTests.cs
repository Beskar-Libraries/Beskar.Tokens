using System.Text;
using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;
using Beskar.Tokens.Crypto;
using Beskar.Tokens.Passwords;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace Beskar.Tokens.Tests;

public sealed class Argon2OfficialComplianceSuiteTests
{
   [Test]
   public async Task PhcWinnerArgon2V19OfficialSuiteMatchesAll16VectorsAndPhcEncodings()
   {
      (Argon2Type Type, int Iterations, int MemoryKiB, int Lanes, string Password, string Salt, string ExpectedHex, string ExpectedPhc)[] vectors =
      [
         (Argon2Type.Argon2i, 2, 65_536, 1, "password", "somesalt",
            "c1628832147d9720c5bd1cfd61367078729f6dfb6f8fea9ff98158e0d7816ed0",
            "$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$wWKIMhR9lyDFvRz9YTZweHKfbftvj+qf+YFY4NeBbtA"),
         (Argon2Type.Argon2i, 2, 262_144, 1, "password", "somesalt",
            "296dbae80b807cdceaad44ae741b506f14db0959267b183b118f9b24229bc7cb",
            "$argon2i$v=19$m=262144,t=2,p=1$c29tZXNhbHQ$KW266AuAfNzqrUSudBtQbxTbCVkmexg7EY+bJCKbx8s"),
         (Argon2Type.Argon2i, 2, 256, 1, "password", "somesalt",
            "89e9029f4637b295beb027056a7336c414fadd43f6b208645281cb214a56452f",
            "$argon2i$v=19$m=256,t=2,p=1$c29tZXNhbHQ$iekCn0Y3spW+sCcFanM2xBT63UP2sghkUoHLIUpWRS8"),
         (Argon2Type.Argon2i, 2, 256, 2, "password", "somesalt",
            "4ff5ce2769a1d7f4c8a491df09d41a9fbe90e5eb02155a13e4c01e20cd4eab61",
            "$argon2i$v=19$m=256,t=2,p=2$c29tZXNhbHQ$T/XOJ2mh1/TIpJHfCdQan76Q5esCFVoT5MAeIM1Oq2E"),
         (Argon2Type.Argon2i, 1, 65_536, 1, "password", "somesalt",
            "d168075c4d985e13ebeae560cf8b94c3b5d8a16c51916b6f4ac2da3ac11bbecf",
            "$argon2i$v=19$m=65536,t=1,p=1$c29tZXNhbHQ$0WgHXE2YXhPr6uVgz4uUw7XYoWxRkWtvSsLaOsEbvs8"),
         (Argon2Type.Argon2i, 4, 65_536, 1, "password", "somesalt",
            "aaa953d58af3706ce3df1aefd4a64a84e31d7f54175231f1285259f88174ce5b",
            "$argon2i$v=19$m=65536,t=4,p=1$c29tZXNhbHQ$qqlT1YrzcGzj3xrv1KZKhOMdf1QXUjHxKFJZ+IF0zls"),
         (Argon2Type.Argon2i, 2, 65_536, 1, "differentpassword", "somesalt",
            "14ae8da01afea8700c2358dcef7c5358d9021282bd88663a4562f59fb74d22ee",
            "$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$FK6NoBr+qHAMI1jc73xTWNkCEoK9iGY6RWL1n7dNIu4"),
         (Argon2Type.Argon2i, 2, 65_536, 1, "password", "diffsalt",
            "b0357cccfbef91f3860b0dba447b2348cbefecadaf990abfe9cc40726c521271",
            "$argon2i$v=19$m=65536,t=2,p=1$ZGlmZnNhbHQ$sDV8zPvvkfOGCw26RHsjSMvv7K2vmQq/6cxAcmxSEnE"),
         (Argon2Type.Argon2id, 2, 65_536, 1, "password", "somesalt",
            "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7",
            "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"),
         (Argon2Type.Argon2id, 2, 262_144, 1, "password", "somesalt",
            "78fe1ec91fb3aa5657d72e710854e4c3d9b9198c742f9616c2f085bed95b2e8c",
            "$argon2id$v=19$m=262144,t=2,p=1$c29tZXNhbHQ$eP4eyR+zqlZX1y5xCFTkw9m5GYx0L5YWwvCFvtlbLow"),
         (Argon2Type.Argon2id, 2, 256, 1, "password", "somesalt",
            "9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe",
            "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4"),
         (Argon2Type.Argon2id, 2, 256, 2, "password", "somesalt",
            "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037",
            "$argon2id$v=19$m=256,t=2,p=2$c29tZXNhbHQ$bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc"),
         (Argon2Type.Argon2id, 1, 65_536, 1, "password", "somesalt",
            "f6a5adc1ba723dddef9b5ac1d464e180fcd9dffc9d1cbf76cca2fed795d9ca98",
            "$argon2id$v=19$m=65536,t=1,p=1$c29tZXNhbHQ$9qWtwbpyPd3vm1rB1GThgPzZ3/ydHL92zKL+15XZypg"),
         (Argon2Type.Argon2id, 4, 65_536, 1, "password", "somesalt",
            "9025d48e68ef7395cca9079da4c4ec3affb3c8911fe4f86d1a2520856f63172c",
            "$argon2id$v=19$m=65536,t=4,p=1$c29tZXNhbHQ$kCXUjmjvc5XMqQedpMTsOv+zyJEf5PhtGiUghW9jFyw"),
         (Argon2Type.Argon2id, 2, 65_536, 1, "differentpassword", "somesalt",
            "0b84d652cf6b0c4beaef0dfe278ba6a80df6696281d7e0d2891b817d8c458fde",
            "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$C4TWUs9rDEvq7w3+J4umqA32aWKB1+DSiRuBfYxFj94"),
         (Argon2Type.Argon2id, 2, 65_536, 1, "password", "diffsalt",
            "bdf32b05ccc42eb15d58fd19b1f856b113da1e9a5874fdcc544308565aa8141c",
            "$argon2id$v=19$m=65536,t=2,p=1$ZGlmZnNhbHQ$vfMrBczELrFdWP0ZsfhWsRPaHppYdP3MVEMIVlqoFBw")
      ];

      var hasher = new Argon2idPasswordHasher(options: PasswordHasherOptions.OwaspInteractive);
      var output = new byte[32];

      for (var i = 0; i < vectors.Length; i++)
      {
         var v = vectors[i];
         var pwdBytes = Encoding.UTF8.GetBytes(v.Password);
         var saltBytes = Encoding.UTF8.GetBytes(v.Salt);

         Argon2.DeriveKey(v.Type, pwdBytes, saltBytes, [], [], v.Iterations, v.MemoryKiB, v.Lanes, output);
         await Assert.That(Convert.ToHexStringLower(output)).IsEqualTo(v.ExpectedHex);

         if (v.Type == Argon2Type.Argon2id)
         {
            var encoded = PhcHashCodec.FormatArgon2id(v.MemoryKiB, v.Iterations, v.Lanes, [], saltBytes, output);
            await Assert.That(encoded).IsEqualTo(v.ExpectedPhc);
         }

         var verifyRes = hasher.VerifyPassword(v.Password.AsSpan(), v.ExpectedPhc.AsSpan());
         await Assert.That(verifyRes.IsValid).IsTrue();

         var wrongRes = hasher.VerifyPassword("passwore".AsSpan(), v.ExpectedPhc.AsSpan());
         await Assert.That(wrongRes.IsValid).IsFalse();
      }

      string[] invalidPhcCases =
      [
         "$argon2i$v=19$m=65536,t=2,p=1c29tZXNhbHQ$wWKIMhR9lyDFvRz9YTZweHKfbftvj+qf+YFY4NeBbtA",
         "$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQwWKIMhR9lyDFvRz9YTZweHKfbftvj+qf+YFY4NeBbtA",
         "$argon2i$v=19$m=65536,t=2,p=1$$9sTbSlTio3Biev89thdrlKKiCaYsjjYVJxGAL3swxpQ",
         "$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$8iIuixkI73Js3G1uMbezQXD0b8LG4SXGsOwoQkdAQIM"
      ];

      for (var i = 0; i < invalidPhcCases.Length; i++)
      {
         var res = hasher.VerifyPassword("password".AsSpan(), invalidPhcCases[i].AsSpan());
         await Assert.That(res.IsValid).IsFalse();
      }
   }

   [Test]
   public async Task OpenSslEvpKdfOfficialSuiteMatchesAllVectorsAndRejectsInvalidBounds()
   {
      var ones32 = new byte[32];
      var twos16 = new byte[16];
      Array.Fill(ones32, (byte)0x01);
      Array.Fill(twos16, (byte)0x02);
      var digits10 = "1234567890"u8.ToArray();
      var salt8 = "saltsalt"u8.ToArray();

      var emptyPwdOut = new byte[32];
      Argon2.DeriveKey(Argon2Type.Argon2id, [], twos16, [], [], iterations: 3, memorySizeKiB: 32, parallelism: 4, emptyPwdOut);
      await Assert.That(Convert.ToHexStringLower(emptyPwdOut))
         .IsEqualTo("0a34f1abde67086c82e785eaf17c68382259a264f4e61b91cd2763cb75ac189a");

      var default64Out = new byte[64];
      Argon2.DeriveKey(Argon2Type.Argon2d, digits10, salt8, [], [], iterations: 3, memorySizeKiB: 8, parallelism: 1, default64Out);
      await Assert.That(Convert.ToHexStringLower(default64Out))
         .IsEqualTo("d16ad773b1c6400d3193bc3e66271603e9de72bace20af3f89c236f5434cdec99072ddfc6b9c77ea9f386c0e8d7cb0c37cec6ec3277a22c92d5be58ef67c7eaa");

      var twoLane64Out = new byte[64];
      Argon2.DeriveKey(Argon2Type.Argon2d, digits10, salt8, [], [], iterations: 3, memorySizeKiB: 65_536, parallelism: 2, twoLane64Out);
      await Assert.That(Convert.ToHexStringLower(twoLane64Out))
         .IsEqualTo("5ca0ab135de1241454840172696c301c7b8fd99a788cd11cf9699044cadf7fca0a6e3762cb3043a71adf6553db3fd7925101b0ccf8868b098492a4addb2486bc");

      var twoLane128Out = new byte[128];
      Argon2.DeriveKey(Argon2Type.Argon2d, digits10, salt8, [], [], iterations: 3, memorySizeKiB: 65_536, parallelism: 2, twoLane128Out);
      await Assert.That(Convert.ToHexStringLower(twoLane128Out))
         .IsEqualTo("a86c83a19f0b234ecba8c275d16d059153f961e4c39ec9b1be98b3e73d791789363682443ad594334048634e91c493affed0bc29fd329a0e553c00149d6db19af4e4a354aec14dbd575d78ba87d4a4bc4746666e7a4e6ee1572bbffc2eba308a2d825cb7b41fde3a95d5cff0dfa2d0fdd636b32aea8b4a3c532742d330bd1b90");

      var noSecretI = new byte[32];
      Argon2.DeriveKey(Argon2Type.Argon2i, ones32, twos16, [], [], iterations: 3, memorySizeKiB: 32, parallelism: 4, noSecretI);
      await Assert.That(Convert.ToHexStringLower(noSecretI))
         .IsEqualTo("a9a7510e6db4d588ba3414cd0e094d480d683f97b9ccb612a544fe8ef65ba8e0");

      var noSecretId = new byte[32];
      Argon2.DeriveKey(Argon2Type.Argon2id, ones32, twos16, [], [], iterations: 3, memorySizeKiB: 32, parallelism: 4, noSecretId);
      await Assert.That(Convert.ToHexStringLower(noSecretId))
         .IsEqualTo("03aab965c12001c9d7d0d2de33192c0494b684bb148196d73c1df1acaf6d0c2e");

      (int SaltLen, int Iter, int MemKiB, int Lanes, int TagLen)[] invalidParams =
      [
         (16, 3, 799, 100, 32),
         (8, 3, 7, 1, 32),
         (16, 3, 32, 0, 32),
         (16, 3, 32, 0x1000000, 32),
         (16, 3, 32, 1, 3),
         (16, 0, 32, 1, 32),
         (2, 3, 32, 1, 32)
      ];

      for (var i = 0; i < invalidParams.Length; i++)
      {
         var inv = invalidParams[i];
         var threw = false;

         try
         {
            Argon2.DeriveKey(
               Argon2Type.Argon2d,
               digits10,
               new byte[inv.SaltLen],
               [],
               [],
               inv.Iter,
               inv.MemKiB,
               inv.Lanes,
               new byte[inv.TagLen]);
         }
         catch (ArgumentOutOfRangeException)
         {
            threw = true;
         }

         await Assert.That(threw).IsTrue();
      }
   }
}
