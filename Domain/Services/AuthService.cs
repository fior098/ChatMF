using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Domain.Entities;
using Domain.Ports;
using Microsoft.IdentityModel.Tokens;

namespace Domain.Services;

public sealed class AuthService : IAuthService
{
    private readonly IUserRepository _userRepo;
    private readonly IOAuthClientRepository _clientRepo;
    private readonly IAuthorizationCodeRepository _codeRepo;
    private readonly IRefreshTokenRepository _refreshTokenRepo;
    private readonly TimeSpan _accessTtl;
    private readonly TimeSpan _refreshTtl = TimeSpan.FromDays(30);
    private readonly TimeSpan _codeTtl = TimeSpan.FromMinutes(10);
    private readonly string _jwtSecret;

    public AuthService(
        IUserRepository userRepo,
        IOAuthClientRepository clientRepo,
        IAuthorizationCodeRepository codeRepo,
        IRefreshTokenRepository refreshTokenRepo,
        TimeSpan accessTtl,
        string jwtSecret)
    {
        _userRepo = userRepo;
        _clientRepo = clientRepo;
        _codeRepo = codeRepo;
        _refreshTokenRepo = refreshTokenRepo;
        _accessTtl = accessTtl;
        _jwtSecret = jwtSecret;
    }

    public async Task<IssueTokenResult> IssueTokenAsync(string username, string password, CancellationToken ct)
    {
        var user = await _userRepo.GetByUsernameAsync(username, ct);
        if (user is null) return new IssueTokenResult(false, null, null, "User not found");

        if (!VerifyPassword(password, user.PasswordHash))
            return new IssueTokenResult(false, null, null, "Invalid password");

        var token = GenerateJwt(user);
        var expires = DateTime.UtcNow.Add(_accessTtl);

        var refresh = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace("+", "-").Replace("/", "_").Replace("=", "");

        var refreshExpires = DateTime.UtcNow.Add(_refreshTtl);
        await _refreshTokenRepo.SaveAsync(refresh, user.Id, refreshExpires, ct);

        return new IssueTokenResult(true, token, expires, null);
    }

    public async Task<ValidateTokenResult> ValidateTokenAsync(string token, CancellationToken ct)
    {
        var handler = new JwtSecurityTokenHandler();
        var validation = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_jwtSecret)),
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero
        };

        try
        {
            var principal = handler.ValidateToken(token, validation, out _);
            var userIdStr = principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            if (userIdStr is null || !Guid.TryParse(userIdStr, out var userId))
                return new ValidateTokenResult(false, null, null);

            var user = await _userRepo.GetByIdAsync(userId, ct);
            if (user is null)
                return new ValidateTokenResult(false, null, null);

            return new ValidateTokenResult(true, user.Id, user.Username);
        }
        catch
        {
            return new ValidateTokenResult(false, null, null);
        }
    }

    public async Task<bool> RevokeTokenAsync(string token, CancellationToken ct)
    {
        return false;
    }

    public async Task<RegisterResult> RegisterAsync(string username, string password, string email, CancellationToken ct)
    {
        var existing = await _userRepo.GetByUsernameAsync(username, ct);
        if (existing is not null)
            return new RegisterResult(false, null, "Username already exists");

        var hash = HashPassword(password);
        var id = Guid.NewGuid();
        var user = new User(id, username, email, hash, DateTime.UtcNow);

        await _userRepo.CreateAsync(user, ct);

        return new RegisterResult(true, id, null);
    }

    public async Task<AuthorizeResult> AuthorizeAsync(
        string clientId, string redirectUri, string scope, string? state,
        string? codeChallenge, string? codeChallengeMethod,
        string? username, string? password, CancellationToken ct)
    {
        var client = await _clientRepo.GetByClientIdAsync(clientId, ct);
        if (client is null) return new AuthorizeResult(false, null, null, null, "invalid_client");

        if (!client.IsValidRedirectUri(redirectUri))
            return new AuthorizeResult(false, null, null, null, "invalid_redirect_uri");

        var requestedScopes = scope.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (requestedScopes.Any(s => !client.AllowedScopes.Contains(s)))
            return new AuthorizeResult(false, null, null, null, "invalid_scope");

        if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password))
            return new AuthorizeResult(false, null, null, null, "login_required");

        var user = await _userRepo.GetByUsernameAsync(username, ct);
        if (user is null || !VerifyPassword(password, user.PasswordHash))
            return new AuthorizeResult(false, null, null, null, "invalid_login");

        var code = Guid.NewGuid().ToString("N");

        var authCode = new AuthorizationCode(
            code, clientId, user.Id, redirectUri, scope,
            codeChallenge, codeChallengeMethod, state,
            DateTime.UtcNow.Add(_codeTtl), DateTime.UtcNow);

        await _codeRepo.SaveAsync(authCode, ct);

        return new AuthorizeResult(true, code, redirectUri, state, null);
    }

    public async Task<TokenExchangeResult> ExchangeCodeAsync(
        string grantType, string? code, string? redirectUri,
        string clientId, string? clientSecret, string? refreshToken,
        string? codeVerifier, CancellationToken ct)
    {
        if (grantType == "authorization_code")
        {
            if (string.IsNullOrEmpty(code) || string.IsNullOrEmpty(redirectUri))
                return new TokenExchangeResult(false, null, null, null, null, null, "invalid_request");

            var client = await _clientRepo.GetByClientIdAsync(clientId, ct);
            if (client is null)
                return new TokenExchangeResult(false, null, null, null, null, null, "invalid_client");

            if (client.RequireClientSecret && clientSecret != client.ClientSecret)
                return new TokenExchangeResult(false, null, null, null, null, null, "invalid_client");

            var authCode = await _codeRepo.GetAsync(code, ct);
            if (authCode is null || authCode.IsExpired)
                return new TokenExchangeResult(false, null, null, null, null, null, "invalid_grant");

            if (authCode.ClientId != clientId || authCode.RedirectUri != redirectUri)
                return new TokenExchangeResult(false, null, null, null, null, null, "invalid_grant");

            if (!string.IsNullOrEmpty(authCode.CodeChallenge))
            {
                if (string.IsNullOrEmpty(codeVerifier))
                    return new TokenExchangeResult(false, null, null, null, null, null, "invalid_request");

                string challenge = authCode.CodeChallengeMethod == "S256"
                    ? Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)))
                        .Replace("+", "-").Replace("/", "_").Replace("=", "")
                    : codeVerifier;

                if (challenge != authCode.CodeChallenge)
                    return new TokenExchangeResult(false, null, null, null, null, null, "invalid_grant");
            }

            await _codeRepo.DeleteAsync(code, ct);

            var user = await _userRepo.GetByIdAsync(authCode.UserId, ct);
            if (user is null)
                return new TokenExchangeResult(false, null, null, null, null, null, "server_error");

            var accessToken = GenerateJwt(user);

            var newRefresh = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
                .Replace("+", "-").Replace("/", "_").Replace("=", "");

            await _refreshTokenRepo.SaveAsync(newRefresh, user.Id, DateTime.UtcNow.Add(_refreshTtl), ct);

            return new TokenExchangeResult(true, accessToken, "Bearer", (int)_accessTtl.TotalSeconds, newRefresh, authCode.Scope, null);
        }

        if (grantType == "refresh_token")
        {
            if (string.IsNullOrEmpty(refreshToken))
                return new TokenExchangeResult(false, null, null, null, null, null, "invalid_request");

            var (userId, expiresAt) = await _refreshTokenRepo.GetAsync(refreshToken, ct);
            if (userId is null || expiresAt is null || DateTime.UtcNow > expiresAt.Value)
            {
                if (userId is not null) await _refreshTokenRepo.DeleteAsync(refreshToken, ct);
                return new TokenExchangeResult(false, null, null, null, null, null, "invalid_grant");
            }

            var user = await _userRepo.GetByIdAsync(userId.Value, ct);
            if (user is null)
                return new TokenExchangeResult(false, null, null, null, null, null, "invalid_grant");

            var newAccessToken = GenerateJwt(user);

            var newRefresh = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
                .Replace("+", "-").Replace("/", "_").Replace("=", "");

            await _refreshTokenRepo.DeleteAsync(refreshToken, ct);
            await _refreshTokenRepo.SaveAsync(newRefresh, user.Id, DateTime.UtcNow.Add(_refreshTtl), ct);

            return new TokenExchangeResult(true, newAccessToken, "Bearer", (int)_accessTtl.TotalSeconds, newRefresh, "openid profile email", null);
        }

        return new TokenExchangeResult(false, null, null, null, null, null, "unsupported_grant_type");
    }

    public async Task<UserInfoResult> GetUserInfoAsync(string accessToken, CancellationToken ct)
    {
        var validationResult = await ValidateTokenAsync(accessToken, ct);
        if (!validationResult.Valid || validationResult.UserId is null)
            return new UserInfoResult(false, null, null, null, "invalid_token");

        var user = await _userRepo.GetByIdAsync(validationResult.UserId.Value, ct);
        if (user is null)
            return new UserInfoResult(false, null, null, null, "user_not_found");

        return new UserInfoResult(true, user.Id.ToString(), user.Username, user.Email, null);
    }

    private string GenerateJwt(User user)
    {
        var claims = new[]
        {
            new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new Claim(ClaimTypes.Name, user.Username),
            new Claim(ClaimTypes.Email, user.Email)
        };

        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_jwtSecret));
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            claims: claims,
            expires: DateTime.UtcNow.Add(_accessTtl),
            signingCredentials: creds);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private static string HashPassword(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);

        var pbkdf2 = new Rfc2898DeriveBytes(password, salt, 600000, HashAlgorithmName.SHA256);
        byte[] hash = pbkdf2.GetBytes(32);

        byte[] hashBytes = new byte[48];
        Array.Copy(salt, 0, hashBytes, 0, 16);
        Array.Copy(hash, 0, hashBytes, 16, 32);

        return Convert.ToBase64String(hashBytes);
    }

    private static bool VerifyPassword(string password, string storedHash)
    {
        byte[] hashBytes = Convert.FromBase64String(storedHash);
        if (hashBytes.Length != 48) return false;

        byte[] salt = new byte[16];
        Array.Copy(hashBytes, 0, salt, 0, 16);

        var pbkdf2 = new Rfc2898DeriveBytes(password, salt, 600000, HashAlgorithmName.SHA256);
        byte[] hash = pbkdf2.GetBytes(32);

        for (int i = 0; i < 32; i++)
            if (hashBytes[i + 16] != hash[i])
                return false;

        return true;
    }
}