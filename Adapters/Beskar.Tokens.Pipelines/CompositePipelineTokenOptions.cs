using Beskar.Tokens.Contracts.Enums;
using Beskar.Tokens.Contracts.Models;

namespace Beskar.Tokens.Pipelines;

/// <summary>
/// Configuration for <see cref="CompositePipelineTokenAuthenticator"/>.
/// </summary>
public sealed class CompositePipelineTokenOptions
{
   /// <summary>Gets or sets the format issued when <c>ITokenAuthenticator.IssueToken</c> is invoked (defaults to <see cref="TokenFormat.PasetoV4Local"/>).</summary>
   public TokenFormat DefaultIssueFormat { get; init; } = TokenFormat.PasetoV4Local;

   /// <summary>Gets or sets the JWT algorithm used when <see cref="DefaultIssueFormat"/> is <see cref="TokenFormat.Jwt"/>.</summary>
   public JwtAlgorithm DefaultJwtAlgorithm { get; init; } = JwtAlgorithm.HS256;

   /// <summary>Gets or sets optional issuer claim applied to newly issued tokens.</summary>
   public string? Issuer { get; init; }

   /// <summary>Gets or sets optional audience claim applied to newly issued tokens.</summary>
   public string? Audience { get; init; }

   /// <summary>Gets or sets JWT validation rules.</summary>
   public JwtValidationOptions JwtValidation { get; init; } = new();

   /// <summary>Gets or sets PASETO validation rules.</summary>
   public PasetoValidationOptions PasetoValidation { get; init; } = new();

   /// <summary>Gets or sets API key validation rules.</summary>
   public ApiKeyValidationRequest ApiKeyValidation { get; init; } = new();
}
