# ASP.NET Core Adapter (`Beskar.Tokens.AspNetCore`)

`Beskar.Tokens.AspNetCore` integrates `Beskar.Tokens` and `Beskar.Permissions` directly into ASP.NET Core Minimal APIs and HTTP pipelines with zero reflection and NativeAOT support.

## Middleware (`UseBeskarTokens`)

`app.UseBeskarTokens(BeskarTokenAuthOptions)` inspects incoming requests for:
1. `Authorization: Bearer <token>` (auto-detecting PASETO `v3.`/`v4.` tokens, JWTs, or prefixed API keys).
2. Configurable API key header (`X-Api-Key` by default).
3. Optional hardened session cookie (`SessionCookieName`), validated for visible ASCII and zero control characters before token decoding.

```csharp
app.UseBeskarTokens(new BeskarTokenAuthOptions
{
   RejectInvalidCredentialsImmediately = true,
   ApiKeyHeaderName = "X-Api-Key",
   JwtValidation = new JwtValidationOptions
   {
      AllowedAlgorithms = [JwtAlgorithm.EdDSA],
      ExpectedIssuer = "https://auth.example.com",
      ExpectedAudience = "orders-api"
   },
   PasetoValidation = new PasetoValidationOptions
   {
      AllowedVersions = [PasetoVersion.V4],
      AllowedPurposes = [PasetoPurpose.Local]
   }
});
```

On success, the middleware attaches a `BeskarAuthContext` (accessible via `httpContext.GetBeskarAuthContext()`) and sets `HttpContext.User` with canonical claims.

## JWKS Discovery Endpoint (`MapBeskarJwks`)

```csharp
app.MapBeskarJwks("/.well-known/jwks.json");
```

Exports active and non-revoked retired asymmetric public keys (`EC`, `RSA`, `OKP`, and post-quantum `AKP`) with `Cache-Control` and `X-Content-Type-Options: nosniff` headers.

## Endpoint & Route-Group Authorization (`RequirePermissions<TMask>`)

`RequirePermissions<TMask>` works on both individual endpoints (`RouteHandlerBuilder`) and route groups (`RouteGroupBuilder`):

```csharp
var orders = app.MapGroup("/tenants/{tenantId}/orders")
   .RequirePermissions(
      WebApiPermissionMask.OrdersRead,
      targetTenantResolver: static ctx => ctx.Request.RouteValues["tenantId"] as string);

orders.MapGet("/", static (HttpContext ctx) =>
{
   var auth = ctx.GetBeskarAuthContext();
   return Results.Ok(new { auth.SubjectId, Format = auth.Format.ToFastString() });
});

orders.MapDelete("/{id}", static (string id) => Results.Ok(new { deleted = id }))
   .RequirePermissions(
      WebApiPermissionMask.OrdersDelete,
      requireMfa: true,
      maxMfaAge: TimeSpan.FromMinutes(15),
      targetTenantResolver: static ctx => ctx.Request.RouteValues["tenantId"] as string,
      scopeResolver: static ctx => PermissionScope.Chain(
         PermissionScope.Organization((string)ctx.Request.RouteValues["tenantId"]!)));
```

### Resolution Order & Step-Up MFA

- When `IScopedPermissionEvaluator<TMask>` is registered, filters evaluate tenant isolation, compile-time + DB role grants/denies, nested groups, JIT overrides, scope attenuation, and server-side `IMfaElevationStore` windows automatically.
- Unauthenticated requests receive `401 Unauthorized` with `WWW-Authenticate: Bearer`.
- Denied requests receive `403 Forbidden` with a structured JSON payload (`{"error":"forbidden","reason":"<PermissionDenyReason>"}`), never leaking internal role layouts or secret values.
