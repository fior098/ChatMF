namespace Domain.Entities;

public sealed class OAuthClient
{
    public OAuthClient(
        string clientId,
        string? clientSecret,
        bool requireClientSecret,
        string name,
        IReadOnlyList<string> redirectUris,
        IReadOnlyList<string> allowedScopes)
    {
        ClientId = clientId;
        ClientSecret = clientSecret;
        RequireClientSecret = requireClientSecret;
        Name = name;
        RedirectUris = redirectUris;
        AllowedScopes = allowedScopes;
    }

    public string ClientId { get; }
    public string? ClientSecret { get; }
    public bool RequireClientSecret { get; }
    public string Name { get; }
    public IReadOnlyList<string> RedirectUris { get; }
    public IReadOnlyList<string> AllowedScopes { get; }

    public bool IsValidRedirectUri(string uri) => RedirectUris.Contains(uri);
    public bool SupportsPKCE => !RequireClientSecret;
}