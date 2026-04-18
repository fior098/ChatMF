namespace Domain.Entities;

public sealed class AuthorizationCode
{
    public AuthorizationCode(
        string code,
        string clientId,
        Guid userId,
        string redirectUri,
        string scope,
        string? codeChallenge,
        string? codeChallengeMethod,
        string? state,
        DateTime expiresAt,
        DateTime createdAt)
    {
        Code = code;
        ClientId = clientId;
        UserId = userId;
        RedirectUri = redirectUri;
        Scope = scope;
        CodeChallenge = codeChallenge;
        CodeChallengeMethod = codeChallengeMethod;
        State = state;
        ExpiresAt = expiresAt;
        CreatedAt = createdAt;
    }

    public string Code { get; }
    public string ClientId { get; }
    public Guid UserId { get; }
    public string RedirectUri { get; }
    public string Scope { get; }
    public string? CodeChallenge { get; }
    public string? CodeChallengeMethod { get; }
    public string? State { get; }
    public DateTime ExpiresAt { get; }
    public DateTime CreatedAt { get; }

    public bool IsExpired => DateTime.UtcNow > ExpiresAt;
}