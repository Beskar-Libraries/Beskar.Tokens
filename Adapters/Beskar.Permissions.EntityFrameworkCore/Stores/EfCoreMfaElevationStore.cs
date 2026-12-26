using System.Globalization;
using Beskar.Permissions.Contracts.Interfaces;
using Beskar.Permissions.Contracts.Models;
using Beskar.Permissions.Contracts.Primitives;
using Beskar.Permissions.EntityFrameworkCore.Entities;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Permissions.EntityFrameworkCore.Stores;

/// <summary>
/// Entity Framework Core backed <see cref="IMfaElevationStore"/> persisting time-bounded step-up MFA elevation windows
/// across multi-node backends with tick-exact expiration and strict case-sensitive tenant/session isolation.
/// </summary>
/// <typeparam name="TDbContext">The EF Core <see cref="DbContext"/> hosting <see cref="MfaElevationEntity"/>.</typeparam>
public sealed class EfCoreMfaElevationStore<TDbContext> : IMfaElevationStore
   where TDbContext : DbContext
{
   /// <summary>Default maximum number of expired rows deleted per batch in <see cref="PruneExpiredAsync(CancellationToken)"/>.</summary>
   public const int DefaultPruneBatchSize = 1000;

   private const int MaxUpsertConflictRetries = 3;
   private const int SqlInClauseBatchSize = 500;

   private readonly IDbContextFactory<TDbContext> _contextFactory;
   private readonly TimeProvider _timeProvider;

   /// <summary>Initializes a new <see cref="EfCoreMfaElevationStore{TDbContext}"/>.</summary>
   public EfCoreMfaElevationStore(
      IDbContextFactory<TDbContext> contextFactory,
      TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(contextFactory);
      _contextFactory = contextFactory;
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <inheritdoc />
   public async ValueTask<MfaElevationGrant> GrantElevationAsync(
      string subjectId,
      TimeSpan duration,
      string? tenantId = null,
      string? sessionId = null,
      PermissionScope scope = default,
      string? method = null,
      CancellationToken ct = default)
   {
      ValidateIdentifier(subjectId, nameof(subjectId));

      if (duration <= TimeSpan.Zero)
      {
         throw new ArgumentOutOfRangeException(nameof(duration), "Elevation duration must be positive.");
      }

      var normalizedSession = string.Empty;

      if (!string.IsNullOrEmpty(sessionId))
      {
         ValidateIdentifier(sessionId, nameof(sessionId));
         normalizedSession = sessionId;
      }

      var tenantKey = NormalizeTenant(tenantId);
      var resolvedMethod = string.IsNullOrWhiteSpace(method) ? "mfa" : method.Trim();
      ValidateMethod(resolvedMethod);

      var now = _timeProvider.GetUtcNow();
      var expiresAt = duration > DateTimeOffset.MaxValue - now ? DateTimeOffset.MaxValue : now.Add(duration);
      var scopeKey = scope.Value;
      var keyHash = PermissionEntityKeyHash.ForMfaElevation(tenantKey, subjectId, normalizedSession, scopeKey);

      for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
      {
         await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
         var set = db.Set<MfaElevationEntity>();
         var existing = await set.FindAsync([keyHash], ct).ConfigureAwait(false);

         if (existing is null)
         {
            set.Add(new MfaElevationEntity
            {
               KeyHash = keyHash,
               TenantId = tenantKey,
               SubjectId = subjectId,
               SessionId = normalizedSession,
               ScopeKey = scopeKey,
               Method = resolvedMethod,
               VerifiedAtUtcTicks = now.UtcTicks,
               ExpiresAtUtcTicks = expiresAt.UtcTicks
            });
         }
         else
         {
            EnsureElevationEntityMatches(existing, tenantKey, subjectId, normalizedSession, scopeKey);
            existing.Method = resolvedMethod;
            existing.VerifiedAtUtcTicks = now.UtcTicks;
            existing.ExpiresAtUtcTicks = expiresAt.UtcTicks;
         }

         try
         {
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            break;
         }
         catch (DbUpdateException) when (attempt < MaxUpsertConflictRetries - 1)
         {
            continue;
         }
      }

      return new MfaElevationGrant(
         subjectId,
         string.IsNullOrEmpty(tenantKey) ? null : tenantKey,
         string.IsNullOrEmpty(normalizedSession) ? null : normalizedSession,
         scope,
         now,
         expiresAt,
         resolvedMethod);
   }

   /// <inheritdoc />
   public async ValueTask<MfaElevationGrant?> GetActiveElevationAsync(
      string subjectId,
      string? tenantId = null,
      string? sessionId = null,
      ReadOnlyMemory<PermissionScope> scopeHierarchy = default,
      CancellationToken ct = default)
   {
      if (!string.IsNullOrEmpty(sessionId) && string.IsNullOrWhiteSpace(sessionId))
      {
         throw new ArgumentException("Session identifier cannot be whitespace.", nameof(sessionId));
      }

      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return null;
      }

      var normalizedSession = string.IsNullOrEmpty(sessionId) ? string.Empty : sessionId;
      var scopeSet = BuildEffectiveScopeSet(scopeHierarchy.Span);
      var scopeArray = scopeSet.ToArray();
      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var elevationSet = db.Set<MfaElevationEntity>();
      var rows = new List<MfaElevationEntity>();

      for (var scopeOffset = 0; scopeOffset < scopeArray.Length; scopeOffset += SqlInClauseBatchSize)
      {
         var scopeLen = Math.Min(SqlInClauseBatchSize, scopeArray.Length - scopeOffset);
         var scopeChunk = scopeOffset == 0 && scopeLen == scopeArray.Length
            ? scopeArray
            : scopeArray[scopeOffset..(scopeOffset + scopeLen)];

         var chunkRows = await elevationSet
            .AsNoTracking()
            .Where(e => e.TenantId == tenantKey
               && e.SubjectId == subjectId
               && e.ExpiresAtUtcTicks > nowTicks
               && scopeChunk.Contains(e.ScopeKey)
               && (e.SessionId == string.Empty || (normalizedSession != string.Empty && e.SessionId == normalizedSession)))
            .ToListAsync(ct)
            .ConfigureAwait(false);

         rows.AddRange(chunkRows);
      }

      MfaElevationGrant? best = null;

      for (var i = 0; i < rows.Count; i++)
      {
         var row = rows[i];

         if (!string.Equals(row.TenantId, tenantKey, StringComparison.Ordinal)
            || !string.Equals(row.SubjectId, subjectId, StringComparison.Ordinal)
            || !scopeSet.Contains(row.ScopeKey))
         {
            continue;
         }

         if (!string.IsNullOrEmpty(row.SessionId)
            && !string.Equals(row.SessionId, normalizedSession, StringComparison.Ordinal))
         {
            continue;
         }

         var candidate = new MfaElevationGrant(
            row.SubjectId,
            string.IsNullOrEmpty(row.TenantId) ? null : row.TenantId,
            string.IsNullOrEmpty(row.SessionId) ? null : row.SessionId,
            string.IsNullOrEmpty(row.ScopeKey) ? PermissionScope.Global : PermissionScope.Parse(row.ScopeKey, CultureInfo.InvariantCulture),
            new DateTimeOffset(row.VerifiedAtUtcTicks, TimeSpan.Zero),
            new DateTimeOffset(row.ExpiresAtUtcTicks, TimeSpan.Zero),
            row.Method);

         if (best is null
            || candidate.VerifiedAtUtc > best.VerifiedAtUtc
            || (candidate.VerifiedAtUtc == best.VerifiedAtUtc && candidate.ExpiresAtUtc > best.ExpiresAtUtc))
         {
            best = candidate;
         }
      }

      return best;
   }

   /// <inheritdoc />
   public async ValueTask<bool> RevokeElevationAsync(
      string subjectId,
      string? tenantId = null,
      string? sessionId = null,
      PermissionScope? scope = null,
      CancellationToken ct = default)
   {
      if (!string.IsNullOrEmpty(sessionId) && string.IsNullOrWhiteSpace(sessionId))
      {
         throw new ArgumentException("Session identifier cannot be whitespace.", nameof(sessionId));
      }

      var tenantKey = NormalizeTenant(tenantId);

      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return false;
      }

      var filterSession = !string.IsNullOrEmpty(sessionId);
      var targetSession = filterSession ? sessionId! : string.Empty;

      for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
      {
         await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
         var set = db.Set<MfaElevationEntity>();
         var query = set.Where(e => e.TenantId == tenantKey && e.SubjectId == subjectId);

         if (filterSession)
         {
            query = query.Where(e => e.SessionId == targetSession);
         }

         if (scope.HasValue)
         {
            var scopeVal = scope.Value.Value;
            query = query.Where(e => e.ScopeKey == scopeVal);
         }

         var rows = await query.ToListAsync(ct).ConfigureAwait(false);
         List<string>? matchingKeyHashes = null;

         for (var i = 0; i < rows.Count; i++)
         {
            var row = rows[i];

            if (!string.Equals(row.TenantId, tenantKey, StringComparison.Ordinal)
               || !string.Equals(row.SubjectId, subjectId, StringComparison.Ordinal))
            {
               continue;
            }

            if (filterSession && !string.Equals(row.SessionId, targetSession, StringComparison.Ordinal))
            {
               continue;
            }

            if (scope.HasValue && !string.Equals(row.ScopeKey, scope.Value.Value, StringComparison.Ordinal))
            {
               continue;
            }

            set.Remove(row);
            matchingKeyHashes ??= new List<string>(rows.Count);
            matchingKeyHashes.Add(row.KeyHash);
         }

         if (matchingKeyHashes is null)
         {
            return false;
         }

         try
         {
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return true;
         }
         catch (DbUpdateConcurrencyException) when (attempt < MaxUpsertConflictRetries - 1)
         {
            continue;
         }
         catch (DbUpdateConcurrencyException)
         {
            return await RevokeRowsIndividuallyAsync(matchingKeyHashes, ct).ConfigureAwait(false);
         }
      }

      return false;
   }

   /// <summary>Deletes all expired elevation rows in bounded batches and returns the total number of rows pruned.</summary>
   public ValueTask<int> PruneExpiredAsync(CancellationToken ct = default)
      => PruneExpiredAsync(DefaultPruneBatchSize, ct);

   /// <summary>Deletes all expired elevation rows in batches of at most <paramref name="batchSize"/> rows and returns the total number of rows pruned.</summary>
   public async ValueTask<int> PruneExpiredAsync(int batchSize, CancellationToken ct = default)
   {
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(batchSize);

      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
      var totalPruned = 0;

      while (true)
      {
         ct.ThrowIfCancellationRequested();

         await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
         var set = db.Set<MfaElevationEntity>();
         var expired = await set
            .Where(e => e.ExpiresAtUtcTicks <= nowTicks)
            .OrderBy(e => e.ExpiresAtUtcTicks)
            .Take(batchSize)
            .ToListAsync(ct)
            .ConfigureAwait(false);

         if (expired.Count == 0)
         {
            break;
         }

         set.RemoveRange(expired);

         try
         {
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            totalPruned += expired.Count;
         }
         catch (DbUpdateConcurrencyException)
         {
            totalPruned += await PruneRowsIndividuallyAsync(expired, nowTicks, ct).ConfigureAwait(false);
         }

         if (expired.Count < batchSize)
         {
            break;
         }
      }

      return totalPruned;
   }

   private async ValueTask<bool> RevokeRowsIndividuallyAsync(List<string> keyHashes, CancellationToken ct)
   {
      var anyRemoved = false;

      for (var i = 0; i < keyHashes.Count; i++)
      {
         ct.ThrowIfCancellationRequested();
         var keyHash = keyHashes[i];

         for (var attempt = 0; attempt < MaxUpsertConflictRetries; attempt++)
         {
            await using var rowDb = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            var rowSet = rowDb.Set<MfaElevationEntity>();
            var current = await rowSet.FindAsync([keyHash], ct).ConfigureAwait(false);

            if (current is null)
            {
               break;
            }

            rowSet.Remove(current);

            try
            {
               await rowDb.SaveChangesAsync(ct).ConfigureAwait(false);
               anyRemoved = true;
               break;
            }
            catch (DbUpdateConcurrencyException) when (attempt < MaxUpsertConflictRetries - 1)
            {
               continue;
            }
         }
      }

      return anyRemoved;
   }

   private async ValueTask<int> PruneRowsIndividuallyAsync(
      List<MfaElevationEntity> candidates,
      long nowTicks,
      CancellationToken ct)
   {
      var pruned = 0;

      for (var i = 0; i < candidates.Count; i++)
      {
         ct.ThrowIfCancellationRequested();
         var candidate = candidates[i];

         await using var rowDb = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
         var rowSet = rowDb.Set<MfaElevationEntity>();
         var current = await rowSet.FindAsync([candidate.KeyHash], ct).ConfigureAwait(false);

         if (current is null || current.ExpiresAtUtcTicks > nowTicks)
         {
            continue;
         }

         rowSet.Remove(current);

         try
         {
            await rowDb.SaveChangesAsync(ct).ConfigureAwait(false);
            pruned++;
         }
         catch (DbUpdateConcurrencyException)
         {
            // ignored
         }
      }

      return pruned;
   }

   private static HashSet<string> BuildEffectiveScopeSet(ReadOnlySpan<PermissionScope> scopeHierarchy)
   {
      var set = new HashSet<string>(StringComparer.Ordinal)
      {
         PermissionScope.Global.Value
      };

      for (var i = 0; i < scopeHierarchy.Length; i++)
      {
         set.Add(scopeHierarchy[i].Value);
      }

      return set;
   }

   private static string NormalizeTenant(string? tenantId)
   {
      if (string.IsNullOrEmpty(tenantId))
      {
         return string.Empty;
      }

      ValidateIdentifier(tenantId, nameof(tenantId));
      return tenantId;
   }

   private static void ValidateIdentifier(string value, string paramName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(value, paramName);

      if (value.Length > 128)
      {
         throw new ArgumentException("Identifier exceeds 128 characters.", paramName);
      }

      for (var i = 0; i < value.Length; i++)
      {
         if (char.IsControl(value[i]))
         {
            throw new ArgumentException("Identifier cannot contain control characters.", paramName);
         }
      }

      if (PermissionEntityKeyHash.HasUnpairedSurrogates(value.AsSpan()))
      {
         throw new ArgumentException("Identifier cannot contain unpaired UTF-16 surrogates.", paramName);
      }
   }

   private static void ValidateMethod(string value)
   {
      if (value.Length > 64)
      {
         throw new ArgumentException("MFA method name exceeds 64 characters.", "method");
      }

      for (var i = 0; i < value.Length; i++)
      {
         if (char.IsControl(value[i]))
         {
            throw new ArgumentException("MFA method name cannot contain control characters.", "method");
         }
      }

      if (PermissionEntityKeyHash.HasUnpairedSurrogates(value.AsSpan()))
      {
         throw new ArgumentException("MFA method name cannot contain unpaired UTF-16 surrogates.", "method");
      }
   }

   private static void EnsureElevationEntityMatches(
      MfaElevationEntity entity,
      string tenantKey,
      string subjectId,
      string normalizedSession,
      string scopeKey)
   {
      if (!string.Equals(entity.TenantId, tenantKey, StringComparison.Ordinal)
         || !string.Equals(entity.SubjectId, subjectId, StringComparison.Ordinal)
         || !string.Equals(entity.SessionId, normalizedSession, StringComparison.Ordinal)
         || !string.Equals(entity.ScopeKey, scopeKey, StringComparison.Ordinal))
      {
         throw new InvalidOperationException("Persisted MFA elevation entity key mismatch detected.");
      }
   }
}
