using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.AspNetCore;

/// <summary>
/// Options controlling <see cref="BeskarTokenAuthenticationMiddleware"/> credential extraction and validation.
/// </summary>
public sealed class BeskarTokenAuthOptions
{
   /// <summary>Gets or sets the HTTP header name inspected for prefixed API keys (defaults to <c>"X-Api-Key"</c>).</summary>
   public string ApiKeyHeaderName { get; init; } = "X-Api-Key";

   /// <summary>
   /// Gets or sets an optional <c>HttpOnly</c> session cookie name inspected for PASETO or JWT tokens
   /// when neither <c>Authorization</c> nor <see cref="ApiKeyHeaderName"/> is supplied.
   /// </summary>
   public string? SessionCookieName { get; init; }

   /// <summary>
   /// Gets or sets whether unsafe HTTP methods authenticated via <see cref="SessionCookieName"/> enforce
   /// same-origin <c>Sec-Fetch-Site</c> and <c>Origin</c> CSRF validation (defaults to <see langword="true"/>).
   /// </summary>
   public bool EnforceCookieCsrfProtection { get; init; } = true;

   /// <summary>
   /// Gets or sets whether unsafe cookie-authenticated requests without <c>Sec-Fetch-Site</c> or <c>Origin</c>
   /// headers are rejected (defaults to <see langword="false"/> for non-browser HTTP clients).
   /// </summary>
   public bool RequireOriginHeadersForCookieWrites { get; init; }

   /// <summary>Gets or sets JWT validation policy.</summary>
   public JwtValidationOptions JwtValidation { get; init; } = new();

   /// <summary>Gets or sets PASETO validation policy.</summary>
   public PasetoValidationOptions PasetoValidation { get; init; } = new();

   /// <summary>Gets or sets base API key validation policy (remote IP and Origin are populated per request).</summary>
   public ApiKeyValidationRequest? ApiKeyValidation { get; init; }

   /// <summary>Gets or sets whether malformed or invalid credentials immediately short-circuit with HTTP 401 (defaults to <see langword="true"/>).</summary>
   public bool RejectInvalidCredentialsImmediately { get; init; } = true;
}
