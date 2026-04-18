namespace Domain.Services;

public interface IAuthService
{
    Task<IssueTokenResult> IssueTokenAsync(string username, string password, CancellationToken ct);
    Task<ValidateTokenResult> ValidateTokenAsync(string token, CancellationToken ct);
    Task<bool> RevokeTokenAsync(string token, CancellationToken ct);
    Task<RegisterResult> RegisterAsync(string username, string password, string email, CancellationToken ct);
    Task<AuthorizeResult> AuthorizeAsync(
        string clientId,
        string redirectUri,
        string scope,
        string? state,
        string? codeChallenge,
        string? codeChallengeMethod,
        string? username,
        string? password,
        CancellationToken ct);
    Task<TokenExchangeResult> ExchangeCodeAsync(
        string grantType,
        string? code,
        string? redirectUri,
        string clientId,
        string? clientSecret,
        string? refreshToken,
        string? codeVerifier,
        CancellationToken ct);
    Task<UserInfoResult> GetUserInfoAsync(string accessToken, CancellationToken ct);
}

public record RegisterResult(bool Success, Guid? UserId, string? Error);
public record AuthorizeResult(bool Success, string? Code, string? RedirectUri, string? State, string? Error);
public record TokenExchangeResult(
    bool Success,
    string? AccessToken,
    string? TokenType,
    int? ExpiresIn,
    string? RefreshToken,
    string? Scope,
    string? Error);
public record UserInfoResult(bool Success, string? Sub, string? Username, string? Email, string? Error);