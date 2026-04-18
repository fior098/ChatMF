using Api.Services;
using Domain.Services;
using Infrastructure.Extensions;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using System.Text;
using System.Web;

var builder = WebApplication.CreateBuilder(args);

builder.Configuration.AddEnvironmentVariables();

string postgres = builder.Configuration.GetConnectionString("Postgres")
    ?? "Host=localhost;Database=authdb;Username=authuser;Password=authpass";

string redis = builder.Configuration.GetConnectionString("Redis")
    ?? "localhost:6379";

int tokenTtlSec = builder.Configuration.GetValue<int>("TokenTtlSeconds", 3600);
string jwtSecret = builder.Configuration["Jwt:Secret"] ?? "super-long-very-secret-key-min-32-chars-!!!";

builder.Services.AddGrpc();

builder.Services.AddInfrastructure(postgres, redis, TimeSpan.FromSeconds(tokenTtlSec), jwtSecret);

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSecret)),
            ClockSkew = TimeSpan.Zero
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

app.MapGrpcService<AuthGrpcService>();

app.MapPost("/register", async (HttpContext ctx, IAuthService auth) =>
{
    var form = await ctx.Request.ReadFormAsync();
    string? username = form["username"];
    string? password = form["password"];
    string? email = form["email"];

    if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password) || string.IsNullOrEmpty(email))
        return Results.BadRequest(new { error = "missing_fields" });

    var result = await auth.RegisterAsync(username, password, email, CancellationToken.None);

    if (!result.Success)
        return Results.BadRequest(new { error = result.Error });

    return Results.Ok(new { user_id = result.UserId });
});

app.MapGet("/.well-known/openid-configuration", () => Results.Json(new
{
    issuer = "https://auth.chatmf.local",
    authorization_endpoint = "https://auth.chatmf.local/oauth/authorize",
    token_endpoint = "https://auth.chatmf.local/oauth/token",
    userinfo_endpoint = "https://auth.chatmf.local/oauth/userinfo",
    response_types_supported = new[] { "code" },
    grant_types_supported = new[] { "authorization_code", "refresh_token" },
    token_endpoint_auth_methods_supported = new[] { "client_secret_basic", "client_secret_post" },
    code_challenge_methods_supported = new[] { "S256", "plain" },
    scopes_supported = new[] { "openid", "profile", "email" }
}));

app.MapGet("/oauth/authorize", (HttpContext ctx) =>
{
    var q = ctx.Request.Query;

    string clientId = q["client_id"];
    string redirectUri = q["redirect_uri"];
    string responseType = q["response_type"];
    string scope = q["scope"];
    string state = q["state"];
    string codeChallenge = q["code_challenge"];
    string codeChallengeMethod = q["code_challenge_method"];

    if (string.IsNullOrEmpty(clientId) || string.IsNullOrEmpty(redirectUri) || responseType != "code")
    {
        var errorUri = $"{redirectUri}?error=invalid_request" + (state is not null ? $"&state={state}" : "");
        return Results.Redirect(errorUri);
    }

    var html = $$"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <title>Sign in</title>
            <style>
                body { font-family: sans-serif; max-width: 400px; margin: 50px auto; }
                input { width: 100%; padding: 8px; margin: 8px 0; }
                button { padding: 10px; width: 100%; background: #0066ff; color: white; border: none; }
            </style>
        </head>
        <body>
            <h2>Sign in to continue</h2>
            <form method="post">
                <input type="hidden" name="client_id" value="{{HttpUtility.HtmlEncode(clientId)}}" />
                <input type="hidden" name="redirect_uri" value="{{HttpUtility.HtmlEncode(redirectUri)}}" />
                <input type="hidden" name="scope" value="{{HttpUtility.HtmlEncode(scope)}}" />
                <input type="hidden" name="state" value="{{HttpUtility.HtmlEncode(state)}}" />
                <input type="hidden" name="code_challenge" value="{{HttpUtility.HtmlEncode(codeChallenge)}}" />
                <input type="hidden" name="code_challenge_method" value="{{HttpUtility.HtmlEncode(codeChallengeMethod)}}" />
                <div><label>Username<br><input type="text" name="username" required /></label></div>
                <div><label>Password<br><input type="password" name="password" required /></label></div>
                <button type="submit">Sign in & Authorize</button>
            </form>
        </body>
        </html>
        """;

    return Results.Content(html, "text/html");
});

app.MapPost("/oauth/authorize", async (HttpContext ctx, IAuthService auth) =>
{
    var form = await ctx.Request.ReadFormAsync();

    string clientId = form["client_id"];
    string redirectUri = form["redirect_uri"];
    string scope = form["scope"];
    string state = form["state"];
    string codeChallenge = form["code_challenge"];
    string codeChallengeMethod = form["code_challenge_method"];
    string username = form["username"];
    string password = form["password"];

    var result = await auth.AuthorizeAsync(
        clientId, redirectUri, scope, state,
        string.IsNullOrEmpty(codeChallenge) ? null : codeChallenge,
        string.IsNullOrEmpty(codeChallengeMethod) ? null : codeChallengeMethod,
        username, password, CancellationToken.None);

    string baseUri = result.RedirectUri ?? redirectUri;

    if (!result.Success || result.Error is not null)
    {
        var error = result.Error ?? "access_denied";
        var query = $"error={error}" + (state is not null ? $"&state={state}" : "");
        return Results.Redirect($"{baseUri}?{query}");
    }

    var successQuery = $"code={result.Code}" + (state is not null ? $"&state={state}" : "");
    return Results.Redirect($"{baseUri}?{successQuery}");
});

app.MapPost("/oauth/token", async (HttpContext ctx, IAuthService auth) =>
{
    var form = await ctx.Request.ReadFormAsync();

    string grantType = form["grant_type"];
    string? code = form["code"];
    string? redirectUri = form["redirect_uri"];
    string clientId = form["client_id"];
    string? clientSecret = form["client_secret"];
    string? refreshToken = form["refresh_token"];
    string? codeVerifier = form["code_verifier"];

    var result = await auth.ExchangeCodeAsync(
        grantType, code, redirectUri, clientId, clientSecret, refreshToken, codeVerifier, CancellationToken.None);

    if (!result.Success)
        return Results.Json(new { error = result.Error ?? "invalid_request" }, statusCode: 400);

    return Results.Json(new
    {
        access_token = result.AccessToken,
        token_type = result.TokenType,
        expires_in = result.ExpiresIn,
        refresh_token = result.RefreshToken,
        scope = result.Scope
    });
});

app.MapGet("/oauth/userinfo", async (HttpContext ctx, IAuthService auth) =>
{
    if (!ctx.User.Identity?.IsAuthenticated ?? true)
        return Results.Unauthorized();

    var authHeader = ctx.Request.Headers.Authorization.ToString();
    if (!authHeader.StartsWith("Bearer ")) return Results.Unauthorized();

    string token = authHeader["Bearer ".Length..];

    var result = await auth.GetUserInfoAsync(token, CancellationToken.None);

    if (!result.Success)
        return Results.Unauthorized();

    return Results.Json(new
    {
        sub = result.Sub,
        username = result.Username,
        email = result.Email
    });
});

app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));

app.Run();