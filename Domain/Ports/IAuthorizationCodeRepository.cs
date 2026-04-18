using Domain.Entities;

namespace Domain.Ports;

public interface IAuthorizationCodeRepository
{
    Task SaveAsync(AuthorizationCode code, CancellationToken cancellationToken);

    Task<AuthorizationCode?> GetAsync(string code, CancellationToken cancellationToken);

    Task DeleteAsync(string code, CancellationToken cancellationToken);
}