using Domain.Entities;

namespace Domain.Ports;

public interface IOAuthClientRepository
{
    Task<OAuthClient?> GetByClientIdAsync(string clientId, CancellationToken cancellationToken);
}