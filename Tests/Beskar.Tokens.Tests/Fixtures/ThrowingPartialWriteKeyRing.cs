using Beskar.Memory.Results;
using Beskar.Secrets.Contracts.Enums;
using Beskar.Secrets.Contracts.Interfaces;
using Beskar.Secrets.Contracts.Models;
using Beskar.Secrets.Contracts.Primitives;

namespace Beskar.Tokens.Tests.Fixtures;

public sealed class ThrowingPartialWriteKeyRing : IKeyRing
{
   public Result<KeyVersionInfo, SecretError> CreateKey(
      string keyName,
      CipherAlgorithm algorithm,
      KeyPurpose purpose,
      TimeSpan? lifetime = null)
      => throw new NotSupportedException();

   public Result<KeyVersionInfo, SecretError> RotateKey(
      string keyName,
      CipherAlgorithm? algorithm = null,
      TimeSpan? lifetime = null)
      => throw new NotSupportedException();

   public VoidResult<SecretError> RevokeKey(string keyName, uint version, bool revokeAllOlder = false)
      => throw new NotSupportedException();

   public Result<KeyVersionInfo, SecretError> ExportPrimaryKey(
      string keyName,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
   {
      destination.Fill(0xAB);
      throw new InvalidOperationException("Simulated HSM failure after partial key export.");
   }

   public Result<KeyVersionInfo, SecretError> ExportKeyVersion(
      string keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
   {
      destination.Fill(0xCD);
      throw new InvalidOperationException("Simulated HSM failure after partial version export.");
   }

   public Result<KeyVersionInfo, SecretError> ExportKeyVersion(
      ReadOnlySpan<char> keyName,
      uint version,
      KeyPurpose expectedPurpose,
      Span<byte> destination)
   {
      destination.Fill(0xCD);
      throw new InvalidOperationException("Simulated HSM failure after partial version export.");
   }

   public Result<KeyVersionInfo, SecretError> GetPrimaryKeyInfo(string keyName)
      => throw new NotSupportedException();

   public IReadOnlyList<KeyVersionInfo> ListKeys()
      => [];

   public bool NeedsRewrap(string keyName, uint version)
      => false;

   public void Dispose()
   {
   }
}
