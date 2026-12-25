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

      var normalizedSession = string.IsNullOrWhiteSpace(sessionId) ? string.Empty : sessionId;

      if (normalizedSession.Length > 0)
      {
         ValidateIdentifier(normalizedSession, nameof(sessionId));
      }

      var tenantKey = NormalizeTenant(tenantId);

      if (tenantKey.Length > 0)
      {
         ValidateIdentifier(tenantKey, nameof(tenantId));
      }

      var resolvedMethod = string.IsNullOrWhiteSpace(method) ? "mfa" : method.Trim();
      ValidateMethod(resolvedMethod);

      var now = _timeProvider.GetUtcNow();
      var expiresAt = duration > DateTimeOffset.MaxValue - now ? DateTimeOffset.MaxValue : now.Add(duration);
      var scopeKey = scope.Value;

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var set = db.Set<MfaElevationEntity>();
      var existingRows = await set
         .Where(e => e.TenantId == tenantKey
            && e.SubjectId == subjectId
            && e.SessionId == normalizedSession
            && e.ScopeKey == scopeKey)
         .ToListAsync(ct)
         .ConfigureAwait(false);

      var existing = FindMatching(existingRows, tenantKey, subjectId, normalizedSession, scopeKey);

      if (existing is null)
      {
         set.Add(new MfaElevationEntity
         {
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
         existing.Method = resolvedMethod;
         existing.VerifiedAtUtcTicks = now.UtcTicks;
         existing.ExpiresAtUtcTicks = expiresAt.UtcTicks;
      }

      await db.SaveChangesAsync(ct).ConfigureAwait(false);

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
      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return null;
      }

      var tenantKey = NormalizeTenant(tenantId);
      var normalizedSession = string.IsNullOrWhiteSpace(sessionId) ? string.Empty : sessionId;
      var scopeSet = BuildEffectiveScopeSet(scopeHierarchy.Span);
      var scopeArray = scopeSet.ToArray();
      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var rows = await db.Set<MfaElevationEntity>()
         .AsNoTracking()
         .Where(e => e.TenantId == tenantKey
            && e.SubjectId == subjectId
            && e.ExpiresAtUtcTicks > nowTicks
            && scopeArray.Contains(e.ScopeKey)
            && (e.SessionId == string.Empty || (normalizedSession != string.Empty && e.SessionId == normalizedSession)))
         .ToListAsync(ct)
         .ConfigureAwait(false);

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
      if (string.IsNullOrWhiteSpace(subjectId))
      {
         return false;
      }

      var tenantKey = NormalizeTenant(tenantId);
      var filterSession = !string.IsNullOrWhiteSpace(sessionId);
      var targetSession = filterSession ? sessionId! : string.Empty;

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
      var removed = false;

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
         removed = true;
      }

      if (removed)
      {
         await db.SaveChangesAsync(ct).ConfigureAwait(false);
      }

      return removed;
   }

   /// <summary>Deletes all expired elevation rows from the backing database and returns the number of rows pruned.</summary>
   public async ValueTask<int> PruneExpiredAsync(CancellationToken ct = default)
   {
      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
      await using var db = await _contextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
      var set = db.Set<MfaElevationEntity>();
      var expired = await set
         .Where(e => e.ExpiresAtUtcTicks <= nowTicks)
         .ToListAsync(ct)
         .ConfigureAwait(false);

      if (expired.Count == 0)
      {
         return 0;
      }

      set.RemoveRange(expired);
      await db.SaveChangesAsync(ct).ConfigureAwait(false);
      return expired.Count;
   }

   private static MfaElevationEntity? FindMatching(
      List<MfaElevationEntity> rows,
      string tenantKey,
      string subjectId,
      string sessionId,
      string scopeKey)
   {
      for (var i = 0; i < rows.Count; i++)
      {
         if (string.Equals(rows[i].TenantId, tenantKey, StringComparison.Ordinal)
            && string.Equals(rows[i].SubjectId, subjectId, StringComparison.Ordinal)
            && string.Equals(rows[i].SessionId, sessionId, StringComparison.Ordinal)
            && string.Equals(rows[i].ScopeKey, scopeKey, StringComparison.Ordinal))
         {
            return rows[i];
         }
      }

      return null;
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
      => string.IsNullOrEmpty(tenantId) ? string.Empty : tenantId;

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
   }
}
