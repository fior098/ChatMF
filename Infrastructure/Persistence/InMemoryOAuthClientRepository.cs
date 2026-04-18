using Domain.Entities;
using Domain.Ports;

namespace Infrastructure.Persistence;

public sealed class InMemoryOAuthClientRepository : IOAuthClientRepository
{
    private readonly Dictionary<string, OAuthClient> _clients;

    public InMemoryOAuthClientRepository()
    {
        _clients = new Dictionary<string, OAuthClient>
        {
            ["chatmf-gateway"] = new OAuthClient(
                clientId: "chatmf-gateway",
                clientSecret: "gateway-secret-key-12345",
                name: "ChatMF Gateway",
                redirectUris: new[] { "http://localhost:3000/callback", "https://chatmf.com/callback" },
                allowedScopes: new[] { "openid", "profile", "email" }),

            ["chatmf-web"] = new OAuthClient(
                clientId: "chatmf-web",
                clientSecret: "web-secret-key-67890",
                name: "ChatMF Web App",
                redirectUris: new[] { "http://localhost:5173/callback", "https://app.chatmf.com/callback" },
                allowedScopes: new[] { "openid", "profile" }),

            ["test-client"] = new OAuthClient(
                clientId: "test-client",
                clientSecret: "test-secret",
                name: "Test Client",
                redirectUris: new[] { "http://localhost:8080/callback" },
                allowedScopes: new[] { "openid" }),
        };
    }

    public Task<OAuthClient?> GetByClientIdAsync(string clientId, CancellationToken cancellationToken)
    {
        _clients.TryGetValue(clientId, out OAuthClient? client);
        return Task.FromResult(client);
    }
}