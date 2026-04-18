using Domain.Entities;

namespace Domain.Ports;

public interface ITokenRepository
{
    Task SaveAsync(Session session, CancellationToken cancellationToken);

    Task<Session?> GetAsync(string token, CancellationToken cancellationToken);

    Task DeleteAsync(string token, CancellationToken cancellationToken);
}