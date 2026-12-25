using Beskar.Tokens.Contracts.Enums;

namespace Beskar.Tokens.AspNetCore;

/// <summary>
/// Authenticated request identity snapshot stored in <c>HttpContext.Items</c> by <see cref="BeskarTokenAuthenticationMiddleware"/>.
/// </summary>
public sealed class BeskarAuthContext
{
   /// <summary>Key under which <see cref="BeskarAuthContext"/> is stored in <c>HttpContext.Items</c>.</summary>
   public const string HttpContextItemKey = "Beskar.Tokens.AuthContext";

   /// <summary>Gets an unauthenticated singleton instance.</summary>
   public static BeskarAuthContext Anonymous { get; } = new()
   {
      IsAuthenticated = false,
      SubjectId = string.Empty
   };

   /// <summary>Gets whether the request was authenticated.</summary>
   public bool IsAuthenticated { get; init; }

   /// <summary>Gets the verified subject identifier.</summary>
   public required string SubjectId { get; init; }

   /// <summary>Gets the verified tenant identifier.</summary>
   public string? TenantId { get; init; }

   /// <summary>Gets the verified token identifier or API key public ID.</summary>
   public string? TokenId { get; init; }

   /// <summary>Gets the credential format used to authenticate this request.</summary>
   public TokenFormat Format { get; init; }

   /// <summary>Gets granted scopes.</summary>
   public string[] Scopes { get; init; } = [];

   /// <summary>Gets assigned roles.</summary>
   public string[] Roles { get; init; } = [];

   /// <summary>Gets the optional compact or hex compiled permission mask string.</summary>
   public string? PermissionMaskRaw { get; init; }

   /// <summary>Gets the UTC timestamp of the caller's most recent MFA authentication, when present.</summary>
   public DateTimeOffset? MfaVerifiedAtUtc { get; init; }

   /// <summary>Gets the credential UTC expiration timestamp, when present.</summary>
   public DateTimeOffset? ExpiresAtUtc { get; init; }
}
